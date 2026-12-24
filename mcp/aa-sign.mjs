import {
  ENTRY_POINT,
  VALIDATOR_APPROVED_STRUCT_HASH,
  EIP712_DOMAIN_TYPEHASH,
  KERNEL_EIP712_NAME,
  encodeGetNonce,
  hashUserOp,
  encodeHandleOps,
  encodeSessionEnableData,
  encodeSessionDisableKey,
  packSudoSignature,
  packSessionPluginSignature,
  packEnableSignature,
  sessionValidatorData,
  classifyHandleOpsRevert,
  SIG_MODE_ENABLE,
  isEnableOp,
  requiredPrefund,
} from '../onchain-ui/kernel.mjs';
import { call, jrpc, getRpcUrl, executionRevert } from '../onchain-ui/rpc.mjs';
import { isSupportedChain } from '../onchain-ui/chains.mjs';
import { feesFromBlock, outerHandleOpsGas } from '../onchain-ui/gas.mjs';
import { word, hex } from '../onchain-ui/util.mjs';
import { keccak256, eip712Hash } from './eth-crypto.mjs';
import { castMktx, castSign } from './cast-sign.mjs';
import {
  keystorePath,
  requireUnlockedOwner,
  unlockedOwner,
  withPasswordFile,
  relayerKeystorePath,
  requireUnlockedRelayer,
  unlockedRelayer,
  withRelayerPasswordFile,
} from './keystore.mjs';
import { unlockedSession, sessionUnlock, withUnlockedSession } from './session.mjs';
import { blacksmithHome, loadPolicy, policyCheck, policyEvaluate, reserveSpend, sessionCovers, markDryRun, getDryRunMeta } from './policy.mjs';
import { decodeCallData } from './tools-decode.mjs';
import { encodeBatchProof, encodePermissionProof, permissionMatchesCall, sessionMerkle } from './session-merkle.mjs';
import { checkEip7702Recipients, formatStateDiffSummary, simulateStateDiff } from './simulate.mjs';
import { bindIntent, getBoundIntent, intentHashOf, normalizeIntent, sanitizeRevertReason } from './taint.mjs';
import {
  claimApprovalForSubmit,
  consumeApprovalForSign,
  enqueueApproval,
  getApproval,
  verifyApprovalWysiwys,
} from './approvals.mjs';
import {
  buildWysiwysSummary,
  normalizeSimulationDiffForWysiwys,
  verifyWysiwysSummary,
} from './wysiwys.mjs';
import { recordAuditSafe } from './audit.mjs';
import { checkBreakerGate, evaluateAnomalies, tripBreaker } from './monitor.mjs';
import { activeNamespace } from './namespace.mjs';
import { parsePaymasterAndData, validatePaymasterPolicy, verifyPaymasterOnChain } from './paymaster.mjs';
import { assertKeyNotRevoked } from './tombstone.mjs';
import { recordRevertedGas } from './spend-ledger.mjs';
import { isIntegrityError } from './integrity.mjs';
import { verifyDelegationChain } from './delegation.mjs';

function loadPolicyChecked(policyOpts, ctx = {}) {
  try {
    return loadPolicy(policyOpts);
  } catch (e) {
    if (isIntegrityError(e)) {
      const reason = (e && e.message) || String(e);
      recordAuditSafe({
        event: 'INTEGRITY_MISMATCH',
        chain_id: ctx.chainId ?? null,
        account: ctx.account || '',
        actor: ctx.actor || 'system',
        namespace: ctx.namespace || '',
        decision: 'TRIPPED',
        result: 'integrity_mismatch',
        details: {
          stage: ctx.stage || 'load_policy',
          reason,
          mismatches: Array.isArray(e.mismatches) ? e.mismatches : [],
        },
      });
      try {
        tripBreaker({
          reason,
          rule: 'integrity_mismatch',
          actor: ctx.actor || 'system',
          details: { stage: ctx.stage || 'load_policy', mismatches: e.mismatches || [] },
          now: ctx.now,
        });
      } catch {
      }
    }
    throw e;
  }
}

const strip = (h) => String(h || '').replace(/^0x/i, '').toLowerCase();
const signedHold = new Map();
let liveBusy = false;

export function claimLiveSubmit() {
  if (liveBusy) throw new Error('A live submit is already in progress.');
  liveBusy = true;
  return () => {
    liveBusy = false;
  };
}

function inferSigner(op) {
  const s = strip(op && op.signature);
  if (s.startsWith('00000001')) return 'session';
  if (s.startsWith('00000002')) return 'enable';
  return 'owner';
}

export function rememberSigned(op, userOpHash, meta = {}) {
  signedHold.set(String(userOpHash).toLowerCase(), {
    op,
    signer: meta.signer || inferSigner(op),
    session: meta.session || '',
    sessionEpoch: meta.sessionEpoch != null ? Number(meta.sessionEpoch) : 0,
    approvalId: meta.approvalId || '',
  });
  return op;
}

export function purgeSignedForSession(address) {
  const want = strip(address);
  if (!want) return 0;
  let removed = 0;
  for (const [h, entry] of signedHold.entries()) {
    if (entry && entry.session && strip(entry.session) === want) {
      signedHold.delete(h);
      removed += 1;
    }
  }
  return removed;
}

export function purgeAllSignedSessions() {
  let removed = 0;
  for (const [h, entry] of signedHold.entries()) {
    if (entry && (entry.signer === 'session' || entry.signer === 'enable' || entry.session)) {
      signedHold.delete(h);
      removed += 1;
    }
  }
  return removed;
}

export function heldSigned(userOpHash) {
  const entry = signedHold.get(String(userOpHash).toLowerCase());
  return entry ? entry.op : null;
}

export function heldSignedMeta(userOpHash) {
  return signedHold.get(String(userOpHash).toLowerCase()) || null;
}

export function resolveGasPayer({ isLive, isSessionOp, eoa, gasPayer = 'auto', owner, relayer }) {
  const mode = gasPayer === 'relayer' || gasPayer === 'owner' ? gasPayer : 'auto';
  if (!isLive) {
    if (eoa) {
      const role = relayer && strip(eoa) === strip(relayer.address) ? 'relayer' : 'owner';
      return { from: eoa, role };
    }
    if (mode === 'relayer') {
      if (!relayer) throw new Error('Unlock the relayer keystore or pass eoa for dry_run.');
      return { from: relayer.address, role: 'relayer' };
    }
    if (mode === 'owner') {
      if (!owner) throw new Error('Unlock the owner keystore or pass eoa for dry_run.');
      return { from: owner.address, role: 'owner' };
    }
    if (isSessionOp && relayer) return { from: relayer.address, role: 'relayer' };
    if (owner) return { from: owner.address, role: 'owner' };
    if (relayer) return { from: relayer.address, role: 'relayer' };
    throw new Error('Pass eoa for dry_run, or unlock the owner or relayer keystore.');
  }

  if (mode === 'relayer') {
    if (!relayer) throw new Error('Unlock the relayer keystore to pay outer handleOps gas.');
    if (eoa && strip(eoa) !== strip(relayer.address)) {
      throw new Error('Unlocked relayer keystore address does not match the handleOps EOA.');
    }
    return { from: relayer.address, role: 'relayer' };
  }
  if (mode === 'owner') {
    if (!owner) throw new Error('Unlock the owner keystore to pay outer handleOps gas.');
    if (eoa && strip(eoa) !== strip(owner.address)) {
      throw new Error('Unlocked keystore address does not match the handleOps EOA.');
    }
    return { from: owner.address, role: 'owner' };
  }

  if (eoa) {
    if (relayer && strip(eoa) === strip(relayer.address)) return { from: relayer.address, role: 'relayer' };
    if (owner && strip(eoa) === strip(owner.address)) return { from: owner.address, role: 'owner' };
    if (!owner && !relayer) {
      throw new Error(
        isSessionOp
          ? 'Unlock the relayer keystore (or owner keystore) to pay outer handleOps gas.'
          : 'Unlock the owner keystore (or relayer keystore) to pay outer handleOps gas.',
      );
    }
    throw new Error('Unlocked keystore address does not match the handleOps EOA.');
  }

  if (isSessionOp) {
    if (relayer) return { from: relayer.address, role: 'relayer' };
    if (owner) return { from: owner.address, role: 'owner' };
    throw new Error('Unlock the relayer keystore (or owner keystore) to pay outer handleOps gas.');
  }
  if (owner) return { from: owner.address, role: 'owner' };
  if (relayer) return { from: relayer.address, role: 'relayer' };
  throw new Error('Unlock the owner keystore (or relayer keystore) to pay outer handleOps gas.');
}

export function kernelDomainSeparator(chainId, kernel, version) {
  if (!version) throw new Error('The Kernel EIP-712 domain needs the version of this Kernel’s implementation.');
  const nameHash = keccak256(Buffer.from(KERNEL_EIP712_NAME));
  const verHash = keccak256(Buffer.from(version));
  return keccak256(
    '0x' +
      strip(EIP712_DOMAIN_TYPEHASH) +
      strip(nameHash) +
      strip(verHash) +
      BigInt(chainId).toString(16).padStart(64, '0') +
      strip(kernel).padStart(64, '0'),
  );
}

export function validatorApprovedDigest({ chainId, kernel, selector, validatorData, executor, enableData, version }) {
  const sel = strip(selector).padEnd(8, '0').slice(0, 8).padEnd(64, '0');
  const enableHash = keccak256(enableData);
  const structHash = keccak256(
    '0x' +
      strip(VALIDATOR_APPROVED_STRUCT_HASH) +
      sel +
      strip(validatorData).padStart(64, '0') +
      strip(executor).padStart(64, '0') +
      strip(enableHash),
  );
  return eip712Hash(kernelDomainSeparator(chainId, kernel, version), structHash);
}

export async function userOpHashOf(op, chainId) {
  const cid = Number(chainId);
  if (!isSupportedChain(cid)) {
    throw new Error('chain must be 1 (Ethereum), 8453 (Base), 42161 (Arbitrum), 10 (Optimism), or 137 (Polygon).');
  }
  const rpcChainId = Number(await jrpc(getRpcUrl(), 'eth_chainId', [], 8000));
  if (rpcChainId !== cid) {
    throw new Error(`RPC chainId ${rpcChainId} does not match requested chain ${cid}. Refusing to sign against that node.`);
  }
  return hashUserOp(op, cid);
}

export function emptyOpFields(op, { policy = null, now = Date.now() } = {}) {
  const init = strip(op && op.initCode);
  const pm = strip(op && op.paymasterAndData);
  if (init && init !== '') return 'initCode must be empty. Create the account with the factory first.';
  if (pm && pm !== '') {
    if (!policy || !policy.paymaster_policy || policy.paymaster_policy.enabled !== true) {
      return 'paymasterAndData must be empty.';
    }
    const pmCheck = validatePaymasterPolicy(op, policy, { now });
    if (!pmCheck.ok) return pmCheck.error;
  }
  return '';
}

export function liveSubmitGuards({ exclusiveRpc, chain, rpcChainId, initCode, paymasterAndData, policy = null, now = Date.now() }) {
  const c = Number(chain);
  if (!isSupportedChain(c)) {
    return 'Live handleOps only on Ethereum (1), Base (8453), Arbitrum (42161), Optimism (10), or Polygon (137).';
  }
  if (Number(rpcChainId) !== c) {
    return `RPC chainId ${rpcChainId} does not match requested chain ${c}.`;
  }
  if (!exclusiveRpc) {
    return 'Live handleOps needs an exclusive RPC (rpc argument or Alchemy key). The public snapshot is read-only.';
  }
  return emptyOpFields({ initCode, paymasterAndData }, { policy, now });
}

function resolveIntentForOp(hash, rawIntent, pol) {
  const bound = getBoundIntent(hash);
  if (rawIntent != null) {
    const norm = normalizeIntent(rawIntent);
    const ih = intentHashOf(norm);
    if (bound && bound.intentHash !== ih) {
      throw new Error('intent mismatch: provided intent does not match the intent already bound to this userOpHash.');
    }
    if (!bound) bindIntent(hash, norm);
    return { intent: norm, intentHash: ih };
  }
  if (bound) return { intent: bound.intent, intentHash: bound.intentHash };
  if (pol && pol.require_intent_binding) {
    throw new Error('policy: require_intent_binding — bind a structured intent via prepare_userop before signing or submitting.');
  }
  return { intent: null, intentHash: '' };
}

function compactDiffForApproval(diffSim) {
  if (!diffSim) return null;
  const norm = normalizeSimulationDiffForWysiwys(diffSim);
  return {
    supported: norm.supported,
    method: norm.method,
    summary: formatStateDiffSummary(diffSim),
    stateDiffHash: norm.state_diff_hash,
    kernelNativeOut: norm.kernel_native_out_wei,
    kernelNativeIn: norm.kernel_native_in_wei,
    kernelErc20Out: norm.kernel_erc20_out,
    kernelErc20In: norm.kernel_erc20_in,
    approvals: norm.approvals,
    recipients: norm.recipients,
    assetDeltas: (diffSim.diff && diffSim.diff.assetDeltas) || null,
  };
}

export async function signUserOp(draft, opts = {}) {
  const op = { ...draft, signature: '0x' };
  const ns = activeNamespace(opts.namespace);
  const rawDelegation = opts.delegationChain || opts.delegation || null;
  const pol = loadPolicyChecked(opts.policyOpts, {
    stage: 'sign',
    account: op.sender,
    chainId: opts.chainId,
    actor: opts.signer || 'auto',
    namespace: ns,
    now: opts.now,
  });
  const empty = emptyOpFields(op, { policy: pol, now: opts.now });
  if (empty) throw new Error(empty);
  const gate = checkBreakerGate({
    now: opts.now,
    stage: 'sign',
    actor: opts.signer || 'auto',
    account: op.sender,
    chainId: opts.chainId,
  });
  if (!gate.allowed) throw new Error(gate.error);

  const ev = policyEvaluate(op, pol, {
    balanceSnapshot: opts.balanceSnapshot,
    namespace: ns,
    delegation: rawDelegation,
    chainId: opts.chainId,
    now: opts.now,
    baseFeePerGas: opts.baseFeePerGas,
    relayerGasWei: opts.relayerGasWei,
    relayerBalanceWei: opts.relayerBalanceWei,
  });
  recordAuditSafe({
    event: 'POLICY_DECISION',
    chain_id: opts.chainId,
    account: op.sender,
    policy_hash: pol.policyHash || '',
    actor: opts.signer || 'auto',
    namespace: ns,
    decision: ev.action,
    result: ev.action === 'DENY' ? 'denied' : ev.action === 'APPROVE' ? 'pending_approval' : 'ok',
    details: { stage: 'sign', triggers: ev.triggers },
  });
  if (ev.action === 'DENY') {
    recordAuditSafe({
      event: 'SIGN_DENY',
      chain_id: opts.chainId,
      account: op.sender,
      policy_hash: pol.policyHash || '',
      actor: opts.signer || 'auto',
      namespace: ns,
      decision: 'DENY',
      result: 'denied',
      details: { reason: ev.reason },
    });
    evaluateAnomalies({ policy: pol, now: opts.now });
    throw new Error(ev.reason);
  }
  const eip7702 = await checkEip7702Recipients(op, pol, { jrpcFn: opts.jrpcFn });
  if (!eip7702.ok) {
    recordAuditSafe({
      event: 'SIGN_DENY',
      chain_id: opts.chainId,
      account: op.sender,
      policy_hash: pol.policyHash || '',
      actor: opts.signer || 'auto',
      decision: 'DENY',
      result: 'denied',
      details: { reason: eip7702.error },
    });
    evaluateAnomalies({ policy: pol, now: opts.now });
    throw new Error(eip7702.error);
  }

  const pmParsed = parsePaymasterAndData(op.paymasterAndData);
  if (pmParsed.hasPaymaster && opts.skipPaymasterOnChainCheck !== true) {
    const pmOnChain = await verifyPaymasterOnChain(pmParsed.paymaster, pol, { jrpcFn: opts.jrpcFn });
    if (!pmOnChain.ok) {
      recordAuditSafe({
        event: 'SIGN_DENY',
        chain_id: opts.chainId,
        account: op.sender,
        policy_hash: pol.policyHash || '',
        actor: opts.signer || 'auto',
        namespace: ns,
        decision: 'DENY',
        result: 'denied',
        details: { reason: pmOnChain.error },
      });
      evaluateAnomalies({ policy: pol, now: opts.now });
      throw new Error(pmOnChain.error);
    }
  }

  const hash = await userOpHashOf({ ...op, signature: '0x' }, opts.chainId);
  const { intent, intentHash } = resolveIntentForOp(hash, opts.intent, pol);
  let diffSim = null;
  let stateDiffHash = '';
  if (opts.skipSimulation !== true) {
    diffSim = await simulateStateDiff(op, {
      policy: pol,
      intent,
      requireSimulation: pol.require_simulation,
      jrpcFn: opts.jrpcFn,
    });
    recordAuditSafe({
      event: 'SIMULATION',
      chain_id: opts.chainId,
      account: op.sender,
      user_op_hash: hash,
      policy_hash: pol.policyHash || '',
      actor: opts.signer || 'auto',
      decision: diffSim.ok ? 'PASS' : 'FAIL',
      result: diffSim.ok ? 'ok' : 'failed',
      details: {
        stage: 'sign',
        supported: Boolean(diffSim.supported),
        state_diff_hash: (diffSim.diff && diffSim.diff.stateDiffHash) || '',
        error: diffSim.ok ? '' : diffSim.error || '',
      },
    });
    if (!diffSim.ok) {
      evaluateAnomalies({ policy: pol, now: opts.now });
      throw new Error(diffSim.error);
    }
    if (diffSim.diff) stateDiffHash = diffSim.diff.stateDiffHash;
  }

  const wysiwys = buildWysiwysSummary({
    userOp: op,
    chainId: opts.chainId,
    userOpHash: hash,
    simulationDiff: diffSim,
    planGraph: opts.planGraph || null,
  });
  if (opts.expectedSummaryHash) {
    const wCheck = verifyWysiwysSummary(opts.expectedSummaryHash, {
      userOp: op,
      chainId: opts.chainId,
      userOpHash: hash,
      simulationDiff: diffSim,
      planGraph: opts.planGraph || null,
    });
    if (!wCheck.ok) {
      recordAuditSafe({
        event: 'WYSIWYS_TAMPER',
        chain_id: opts.chainId,
        account: op.sender,
        user_op_hash: hash,
        policy_hash: pol.policyHash || '',
        actor: opts.signer || 'auto',
        namespace: ns,
        decision: 'DENY',
        result: 'wysiwys_mismatch',
        details: {
          stage: 'sign',
          expected_summary_hash: wCheck.expected,
          computed_summary_hash: wCheck.computed,
          reason: wCheck.error,
        },
      });
      evaluateAnomalies({ policy: pol, now: opts.now });
      throw new Error(wCheck.error);
    }
  }

  const approvalTriggers = [...(ev.triggers || [])];
  if (gate.escalateToApprove && gate.trigger) approvalTriggers.push(gate.trigger);
  const approvalReason = approvalTriggers.join('; ');
  const needsApproval = ev.action === 'APPROVE' || gate.escalateToApprove;
  let approvalId = '';
  if (needsApproval) {
    const existingApr = getApproval(hash, { now: opts.now });
    if (!existingApr || existingApr.status === 'pending') {
      const enq = enqueueApproval({
        userOpHash: hash,
        chainId: opts.chainId,
        op,
        policyHash: pol.policyHash || '',
        triggers: approvalTriggers,
        reason: approvalReason,
        simulationDiff: compactDiffForApproval(diffSim),
        intent,
        intentHash,
        planGraph: opts.planGraph || null,
        wysiwys,
        signerRequested: opts.signer || 'auto',
        ttlSeconds: pol.approval_ttl_seconds,
        now: opts.now,
      });
      return {
        status: 'pending_approval',
        approval_id: enq.record.approval_id,
        userOpHash: hash,
        expires_at: enq.record.expires_at,
        triggers: approvalTriggers,
        reason: approvalReason,
        intentHash,
        stateDiffHash,
        summaryHash: enq.record.wysiwys_summary_hash || wysiwys.summaryHash,
        wysiwysSummary: enq.record.wysiwys_summary || wysiwys.summaryText,
      };
    }
    if (existingApr.status === 'expired') {
      throw new Error(`Approval ${existingApr.approval_id} has expired. Rebuild a fresh UserOp.`);
    }
    if (existingApr.status === 'rejected') {
      throw new Error(`Approval ${existingApr.approval_id} was rejected by an operator.`);
    }
    if (existingApr.status === 'consumed') {
      throw new Error(`Approval ${existingApr.approval_id} was already consumed (replay blocked).`);
    }
    try {
      verifyApprovalWysiwys(existingApr, {
        expectedSummaryHash: opts.expectedSummaryHash || wysiwys.summaryHash,
        op,
        chainId: opts.chainId,
        simulationDiff: diffSim,
        planGraph: opts.planGraph || null,
      });
    } catch (e) {
      recordAuditSafe({
        event: 'WYSIWYS_TAMPER',
        chain_id: opts.chainId,
        account: op.sender,
        user_op_hash: hash,
        approval_id: existingApr.approval_id,
        policy_hash: pol.policyHash || '',
        actor: opts.signer || 'auto',
        namespace: ns,
        decision: 'DENY',
        result: 'wysiwys_mismatch',
        details: {
          stage: 'sign_approval_verify',
          stored_summary_hash: existingApr.wysiwys_summary_hash || '',
          computed_summary_hash: wysiwys.summaryHash,
          reason: (e && e.message) || String(e),
        },
      });
      evaluateAnomalies({ policy: pol, now: opts.now });
      throw e;
    }
    approvalId = existingApr.approval_id;
  }

  const owner = unlockedOwner();
  let session = unlockedSession(ns);
  if (!session && owner) {
    try {
      sessionUnlock(undefined, ns);
      session = unlockedSession(ns);
    } catch {
      session = null;
    }
  }
  const prefer = opts.signer === 'owner' ? 'owner' : opts.signer === 'session' ? 'session' : 'auto';
  const sessionMiss = session ? sessionCovers(op, session) : 'no session';
  const useSession = prefer !== 'owner' && session && !sessionMiss;
  if (prefer === 'session' && sessionMiss) throw new Error('Session key cannot sign this UserOp: ' + sessionMiss);

  if (useSession) {
    let verifiedDelegation = null;
    if (rawDelegation) {
      verifiedDelegation = verifyDelegationChain(rawDelegation, {
        policy: pol,
        expectedOwner: pol.policySigner || '',
        now: opts.now != null ? Number(opts.now) : Date.now(),
        account: op.sender,
        chainId: opts.chainId,
      });
      if (String(session.address).toLowerCase() !== String(verifiedDelegation.leaf.delegate).toLowerCase()) {
        throw new Error(
          `DELEGATION_DELEGATE_MISMATCH: unlocked session ${session.address} does not match leaf delegate ${verifiedDelegation.leaf.delegate}.`,
        );
      }
    }
    try {
      assertKeyNotRevoked(session.address, { sessionEpoch: session.epoch ?? 0, account: op.sender });
    } catch (e) {
      recordAuditSafe({
        event: 'TOMBSTONE_VIOLATION',
        chain_id: opts.chainId,
        account: op.sender,
        user_op_hash: hash,
        policy_hash: pol.policyHash || '',
        actor: `session:${session.address}`,
        namespace: ns,
        decision: 'DENY',
        result: 'tombstone_blocked',
        details: { stage: 'sign_userop', reason: (e && e.message) || String(e) },
      });
      evaluateAnomalies({ policy: pol, now: opts.now });
      throw e;
    }
    const held = reserveSpend(op, hash, pol, false, {
      chainId: opts.chainId,
      session: session.address,
      namespace: ns,
      delegation: rawDelegation,
      balanceSnapshot: opts.balanceSnapshot,
      approved: needsApproval,
      now: opts.now,
    });
    if (held) throw new Error(held);
    if (needsApproval) {
      const consumed = consumeApprovalForSign(hash, {
        actor: `session:${session.address}`,
        expectedSummaryHash: wysiwys.summaryHash,
        op,
        chainId: opts.chainId,
        simulationDiff: diffSim,
        planGraph: opts.planGraph || null,
        now: opts.now,
      });
      if (!consumed) throw new Error(`Approval ${approvalId} is no longer valid for signing.`);
      approvalId = consumed.approval_id;
    }
    const sig = withUnlockedSession((file, pw) => castSign(file, pw, hash, { personal: true }), ns);
    let packed = packSessionPluginSignature(session.address, sig);
    if (!session.unrestricted) {
      const decoded = decodeCallData(op.callData);
      const tree = sessionMerkle(session);
      const match = (call) => {
        const raw = String(call.data || '0x').replace(/^0x/i, '');
        if (raw.length < 8) throw new Error('A limited session cannot sign calldata shorter than 4 bytes. The on-chain checker reads data[0:4] and reverts.');
        return tree.perms.findIndex((p) => permissionMatchesCall(p, call));
      };
      if (decoded.kind === 'execute' && decoded.calls.length === 1) {
        const i = match(decoded.calls[0]);
        if (i < 0) throw new Error('No on-chain permission matches this call.');
        packed += encodePermissionProof(tree.perms[i], tree.proofs[i]).slice(2);
      } else if (decoded.kind === 'executeBatch' && decoded.calls.length) {
        const idxs = decoded.calls.map(match);
        if (idxs.some((i) => i < 0)) throw new Error('No on-chain permission matches every call in this batch.');
        packed += encodeBatchProof(idxs.map((i) => tree.perms[i]), idxs.map((i) => tree.proofs[i])).slice(2);
      } else {
        throw new Error('A limited session signs execute or executeBatch.');
      }
    }
    const signed = { ...op, signature: packed };
    rememberSigned(signed, hash, {
      signer: 'session',
      session: session.address,
      sessionEpoch: session.epoch ?? 0,
      intentHash,
      stateDiffHash,
      approvalId,
    });
    recordAuditSafe({
      event: 'SIGN_ALLOW',
      chain_id: opts.chainId,
      account: op.sender,
      user_op_hash: hash,
      approval_id: approvalId,
      policy_hash: pol.policyHash || '',
      actor: `session:${session.address}`,
      namespace: ns,
      decision: needsApproval ? 'APPROVED' : 'ALLOW',
      result: 'ok',
      details: {
        signer: 'session',
        intent_hash: intentHash,
        state_diff_hash: stateDiffHash,
        wysiwys_summary_hash: wysiwys.summaryHash,
      },
    });
    evaluateAnomalies({ policy: pol, now: opts.now });
    return {
      status: 'signed',
      op: signed,
      signer: 'session',
      session: session.address,
      userOpHash: hash,
      intentHash,
      stateDiffHash,
      summaryHash: wysiwys.summaryHash,
      ...(approvalId ? { approval_id: approvalId } : {}),
    };
  }
  if (!owner) {
    throw new Error(
      sessionMiss && session
        ? `Session insufficient (${sessionMiss}) and owner keystore is locked.`
        : 'Unlock the owner keystore (or a covering session key) before sign_userop.',
    );
  }
  const held = reserveSpend(op, hash, pol, false, {
    chainId: opts.chainId,
    namespace: ns,
    delegation: rawDelegation,
    balanceSnapshot: opts.balanceSnapshot,
    approved: needsApproval,
    now: opts.now,
  });
  if (held) throw new Error(held);
  requireUnlockedOwner();
  if (needsApproval) {
    const consumed = consumeApprovalForSign(hash, {
      actor: `owner:${owner.address}`,
      expectedSummaryHash: wysiwys.summaryHash,
      op,
      chainId: opts.chainId,
      simulationDiff: diffSim,
      planGraph: opts.planGraph || null,
      now: opts.now,
    });
    if (!consumed) throw new Error(`Approval ${approvalId} is no longer valid for signing.`);
    approvalId = consumed.approval_id;
  }
  const sig = withPasswordFile((pw) => castSign(keystorePath(), pw, hash, { personal: true }));
  const signed = { ...op, signature: packSudoSignature(sig) };
  rememberSigned(signed, hash, { signer: 'owner', intentHash, stateDiffHash, approvalId });
  recordAuditSafe({
    event: 'SIGN_ALLOW',
    chain_id: opts.chainId,
    account: op.sender,
    user_op_hash: hash,
    approval_id: approvalId,
    policy_hash: pol.policyHash || '',
    actor: `owner:${owner.address}`,
    namespace: ns,
    decision: needsApproval ? 'APPROVED' : 'ALLOW',
    result: 'ok',
    details: {
      signer: 'owner',
      intent_hash: intentHash,
      state_diff_hash: stateDiffHash,
      wysiwys_summary_hash: wysiwys.summaryHash,
    },
  });
  evaluateAnomalies({ policy: pol, now: opts.now });
  return {
    status: 'signed',
    op: signed,
    signer: 'owner',
    owner: owner.address,
    userOpHash: hash,
    intentHash,
    stateDiffHash,
    summaryHash: wysiwys.summaryHash,
    ...(approvalId ? { approval_id: approvalId } : {}),
  };
}

export function buildEnableData(session, nonce) {
  const merkleRoot = session.unrestricted ? '0x' + '00'.repeat(32) : sessionMerkle(session).root;
  return encodeSessionEnableData({
    sessionKey: session.address,
    merkleRoot,
    validAfter: session.validAfter || 0,
    validUntil: session.validUntil || 0xfffffffffffe,
    paymaster: '0x0000000000000000000000000000000000000000',
    nonce,
  });
}

export function signEnableMode({ op, chainId, kernel, session, nonce, validAfter, validUntil, version }) {
  const owner = unlockedOwner();
  if (!owner) throw new Error('Owner keystore must be unlocked to sign the one-time session enable.');
  const va = validAfter ?? session.validAfter ?? 0;
  const vu = validUntil ?? session.validUntil ?? 0xfffffffffffe;
  const enableData = buildEnableData(session, nonce);
  const vdata = sessionValidatorData(va, vu);
  const selector = '0x' + strip(op.callData).slice(0, 8);
  const digest = validatorApprovedDigest({
    chainId,
    kernel,
    selector,
    validatorData: vdata,
    executor: '0x0000000000000000000000000000000000000000',
    enableData,
    version,
  });
  requireUnlockedOwner();
  const enableSig = withPasswordFile((pw) => castSign(keystorePath(), pw, digest, { personal: false }));
  const uohPlaceholder = op;
  return { enableData, digest, enableSig, va, vu, uohPlaceholder, vdata };
}

export async function attachEnableSignature(op, chainId, kernel, session, nonce, version, opts = {}) {
  if (!version) throw new Error('Session enable needs the Kernel EIP-712 version.');
  assertKeyNotRevoked(session.address, { sessionEpoch: session.epoch ?? 0, account: kernel });
  const gate = checkBreakerGate({
    now: opts.now,
    stage: 'enable',
    actor: 'owner',
    account: op.sender,
    chainId,
  });
  if (!gate.allowed) throw new Error(gate.error);
  const asEnable = { ...op, signature: '0x' + SIG_MODE_ENABLE };
  const pol = loadPolicy(opts.policyOpts);
  const denied = policyCheck(asEnable, pol);
  if (denied) throw new Error(denied);
  const pack = signEnableMode({ op, chainId, kernel, session, nonce, version });
  const hash = await userOpHashOf({ ...op, signature: '0x' }, chainId);
  const held = reserveSpend(asEnable, hash, pol, false, { chainId, session: session.address });
  if (held) throw new Error(held);
  const sessionSig = withUnlockedSession((file, pw) => castSign(file, pw, hash, { personal: true }));
  let validatorSig = session.address.replace(/^0x/i, '').toLowerCase() + strip(sessionSig);
  if (!session.unrestricted) {
    const decoded = decodeCallData(op.callData);
    const tree = sessionMerkle(session);
    const match = (c) => {
      const raw = String(c.data || '0x').replace(/^0x/i, '');
      if (raw.length < 8) throw new Error('A limited session cannot sign calldata shorter than 4 bytes. The on-chain checker reads data[0:4] and reverts.');
      return tree.perms.findIndex((p) => permissionMatchesCall(p, c, { allowBareSelector: true }));
    };
    if (decoded.kind === 'execute' && decoded.calls.length === 1) {
      const i = match(decoded.calls[0]);
      if (i < 0) throw new Error('No on-chain permission matches this call.');
      validatorSig += encodePermissionProof(tree.perms[i], tree.proofs[i]).slice(2);
    } else if (decoded.kind === 'executeBatch' && decoded.calls.length) {
      const idxs = decoded.calls.map(match);
      if (idxs.some((i) => i < 0)) throw new Error('No on-chain permission matches every call in this batch.');
      validatorSig += encodeBatchProof(idxs.map((i) => tree.perms[i]), idxs.map((i) => tree.proofs[i])).slice(2);
    } else {
      throw new Error('A limited session enables execute or executeBatch.');
    }
  }
  op.signature = packEnableSignature({
    validAfter: pack.va,
    validUntil: pack.vu,
    enableData: pack.enableData,
    enableSig: pack.enableSig,
    validatorSig: '0x' + validatorSig,
  });
  rememberSigned(op, hash, { signer: 'enable' });
  return { op, userOpHash: hash, enableData: pack.enableData };
}

function aaHint(m) {
  if (/AA25/i.test(m)) return 'AA25 — stale nonce. Rebuild the UserOp.';
  if (classifyHandleOpsRevert(m) === 'prefund' || /AA21/i.test(m)) {
    return 'AA21 — the Kernel cannot cover the prefund. Add ETH to the Kernel or to its EntryPoint deposit, or send less.';
  }
  if (/AA23/i.test(m)) return 'AA23 — validation reverted (not a signature miss). Check session enable, permissions, or callData. ' + m;
  if (classifyHandleOpsRevert(m) === 'sig' || /AA24/i.test(m)) {
    return 'AA24 — signature error. Re-sign the current userOpHash (session keys use personal_sign).';
  }
  return 'handleOps reverted: ' + m;
}

export async function simulateHandleOps(op, from) {
  // The bare-selector call of an enable UserOp may revert by design; the session is installed during validation anyway.
  const revert = isEnableOp(op) ? null : await executionRevert(op.sender, op.callData);
  if (revert != null) {
    const safeRevert = sanitizeRevertReason(revert);
    const text = `The Kernel call reverts${safeRevert ? ` (${safeRevert})` : ''}. handleOps would still include this UserOp and charge gas.`;
    return { ok: false, text, raw: safeRevert };
  }
  try {
    await jrpc(getRpcUrl(), 'eth_call', [{ from, to: ENTRY_POINT, data: encodeHandleOps(op, from) }, 'latest']);
    return { ok: true, text: 'eth_call handleOps succeeded.' };
  } catch (e) {
    const m = sanitizeRevertReason((e && e.message) || 'simulation failed');
    return { ok: false, text: aaHint(m), raw: m };
  }
}

export async function submitUserOp(
  op,
  {
    live = false,
    dry_run,
    chain,
    eoa,
    exclusiveRpc = false,
    gasPayer = 'auto',
    policyOpts,
    intent: rawIntent,
    expectedSummaryHash = '',
    planGraph = null,
    skipSimulation = false,
    jrpcFn,
    now,
    namespace,
    delegation = null,
    delegationChain = null,
  } = {},
) {
  const isLive = live === true && dry_run !== true;
  const ns = activeNamespace(namespace);
  const rawDelegation = delegationChain || delegation || null;
  let submitPol = null;
  try {
    submitPol = loadPolicyChecked(policyOpts, {
      stage: isLive ? 'submit_live' : 'submit_dry_run',
      account: op.sender,
      chainId: chain != null ? Number(chain) : null,
      actor: gasPayer || 'auto',
      namespace: ns,
      now,
    });
  } catch (e) {
    if (isLive || isIntegrityError(e)) throw e;
  }
  const empty = emptyOpFields(op, { policy: submitPol, now });
  if (empty) throw new Error(empty);
  const breakerGate = checkBreakerGate({
    now,
    stage: isLive ? 'submit_live' : 'submit_dry_run',
    actor: gasPayer || 'auto',
    account: op.sender,
    chainId: chain != null ? Number(chain) : null,
  });
  if (!breakerGate.allowed) throw new Error(breakerGate.error);
  const rpcChainHex = await jrpc(getRpcUrl(), 'eth_chainId', [], 8000);
  const rpcChainId = Number(rpcChainHex);
  const claimed = await userOpHashOf({ ...op, signature: '0x' }, chain ?? rpcChainId);
  const storedMeta = heldSignedMeta(claimed);
  if (isLive && !storedMeta) {
    throw new Error('This process has not signed that UserOp. sign_userop keeps the signature here. It is not returned to the chat.');
  }
  if (storedMeta) op = storedMeta.op;
  const isSessionOp = storedMeta ? storedMeta.signer === 'session' : strip(op.signature).startsWith('00000001');
  if (isSessionOp && storedMeta && storedMeta.session) {
    try {
      assertKeyNotRevoked(storedMeta.session, { sessionEpoch: storedMeta.sessionEpoch ?? 0, account: op.sender });
    } catch (e) {
      recordAuditSafe({
        event: 'TOMBSTONE_VIOLATION',
        chain_id: chain != null ? Number(chain) : null,
        account: op.sender,
        user_op_hash: claimed,
        actor: `session:${storedMeta.session}`,
        namespace: ns,
        decision: 'DENY',
        result: 'tombstone_blocked',
        details: { stage: isLive ? 'submit_live' : 'submit_dry_run', reason: (e && e.message) || String(e) },
      });
      evaluateAnomalies({ policy: submitPol, now });
      throw e;
    }
  }
  const payer = resolveGasPayer({
    isLive,
    isSessionOp,
    eoa,
    gasPayer,
    owner: unlockedOwner(),
    relayer: unlockedRelayer(),
  });
  const from = payer.from;
  if (isLive) {
    const g = liveSubmitGuards({
      exclusiveRpc,
      chain,
      rpcChainId,
      initCode: op.initCode,
      paymasterAndData: op.paymasterAndData,
      policy: submitPol,
      now,
    });
    if (g) throw new Error(g);
  } else if (chain != null && Number(chain) !== rpcChainId) {
    throw new Error(`RPC chainId ${rpcChainId} does not match requested chain ${chain}.`);
  }
  const nonceNow = word(await call(ENTRY_POINT, encodeGetNonce(op.sender)));
  if (nonceNow !== BigInt(op.nonce)) {
    throw new Error(`Nonce changed (draft ${op.nonce}, chain ${nonceNow}). Abort — rebuild and re-sign.`);
  }
  const hash = await userOpHashOf(op, chain);
  const releaseLive = isLive ? claimLiveSubmit() : null;
  const spendCtx = {
    chainId: chain,
    session: (storedMeta && storedMeta.session) || '',
    namespace: ns,
    ...(rawDelegation ? { delegation: rawDelegation } : {}),
  };
  try {
    let diffSim = null;
    let resolvedIntentHash = '';
    let livePol = null;
    let liveNeedsApproval = false;
    let liveApprovalId = '';
    if (isLive) {
      livePol = loadPolicyChecked(policyOpts, {
        stage: 'submit_live',
        account: op.sender,
        chainId: chain != null ? Number(chain) : null,
        actor: `${payer.role}:${from}`,
        namespace: ns,
        now,
      });
      const ev = policyEvaluate(op, livePol, {
        namespace: ns,
        delegation: rawDelegation,
        chainId: chain != null ? Number(chain) : null,
        now,
      });
      recordAuditSafe({
        event: 'POLICY_DECISION',
        chain_id: chain,
        account: op.sender,
        user_op_hash: hash,
        policy_hash: livePol.policyHash || '',
        actor: `${payer.role}:${from}`,
        namespace: ns,
        decision: ev.action,
        result: ev.action === 'DENY' ? 'denied' : ev.action === 'APPROVE' ? 'pending_approval' : 'ok',
        details: { stage: 'submit', triggers: ev.triggers },
      });
      if (ev.action === 'DENY') {
        recordAuditSafe({
          event: 'SUBMIT_DENY',
          chain_id: chain,
          account: op.sender,
          user_op_hash: hash,
          policy_hash: livePol.policyHash || '',
          actor: `${payer.role}:${from}`,
          decision: 'DENY',
          result: 'denied',
          details: { reason: ev.reason },
        });
        evaluateAnomalies({ policy: livePol, now });
        throw new Error(ev.reason);
      }
      const eip7702 = await checkEip7702Recipients(op, livePol, { jrpcFn });
      if (!eip7702.ok) throw new Error(eip7702.error);
      const pmParsedLive = parsePaymasterAndData(op.paymasterAndData);
      if (pmParsedLive.hasPaymaster) {
        const pmOnChain = await verifyPaymasterOnChain(pmParsedLive.paymaster, livePol, { jrpcFn });
        if (!pmOnChain.ok) throw new Error(pmOnChain.error);
      }
      const { intent, intentHash } = resolveIntentForOp(hash, rawIntent, livePol);
      resolvedIntentHash = intentHash;
      const dryMeta = getDryRunMeta(hash);
      if (livePol.require_dry_run_first && !dryMeta) {
        throw new Error('policy: require_dry_run_first — call submit_userop without live:true first.');
      }
      if (!skipSimulation) {
        diffSim = await simulateStateDiff(op, {
          policy: livePol,
          intent,
          requireSimulation: livePol.require_simulation,
          jrpcFn,
        });
        if (!diffSim.ok) {
          recordAuditSafe({
            event: 'SIMULATION',
            chain_id: chain,
            account: op.sender,
            user_op_hash: hash,
            policy_hash: livePol.policyHash || '',
            actor: `${payer.role}:${from}`,
            decision: 'FAIL',
            result: 'failed',
            details: { stage: 'submit_live', error: diffSim.error || '' },
          });
          evaluateAnomalies({ policy: livePol, now });
          throw new Error('Live submit blocked: ' + diffSim.error);
        }
        if (dryMeta && dryMeta.stateDiffHash && diffSim.diff && dryMeta.stateDiffHash !== diffSim.diff.stateDiffHash) {
          throw new Error(
            'Live submit blocked: simulated state diff changed since dry-run (on-chain state drifted). Re-run dry_run before live submit.',
          );
        }
      }
      const liveWysiwys = buildWysiwysSummary({
        userOp: op,
        chainId: chain,
        userOpHash: hash,
        simulationDiff: diffSim,
        planGraph,
      });
      if (expectedSummaryHash) {
        const wCheck = verifyWysiwysSummary(expectedSummaryHash, {
          userOp: op,
          chainId: chain,
          userOpHash: hash,
          simulationDiff: diffSim,
          planGraph,
        });
        if (!wCheck.ok) {
          recordAuditSafe({
            event: 'WYSIWYS_TAMPER',
            chain_id: chain,
            account: op.sender,
            user_op_hash: hash,
            policy_hash: livePol.policyHash || '',
            actor: `${payer.role}:${from}`,
            namespace: ns,
            decision: 'DENY',
            result: 'wysiwys_mismatch',
            details: {
              stage: 'submit_live',
              expected_summary_hash: wCheck.expected,
              computed_summary_hash: wCheck.computed,
              reason: wCheck.error,
            },
          });
          evaluateAnomalies({ policy: livePol, now });
          throw new Error('Live submit blocked: ' + wCheck.error);
        }
      }
      const liveTriggers = [...(ev.triggers || [])];
      if (breakerGate.escalateToApprove && breakerGate.trigger) liveTriggers.push(breakerGate.trigger);
      const liveReason = liveTriggers.join('; ');
      if (ev.action === 'APPROVE' || breakerGate.escalateToApprove) {
        liveNeedsApproval = true;
        const existingApr = getApproval(hash, { now });
        if (!existingApr || existingApr.status === 'pending') {
          const enq = enqueueApproval({
            userOpHash: hash,
            chainId: chain,
            op,
            policyHash: livePol.policyHash || '',
            triggers: liveTriggers,
            reason: liveReason,
            simulationDiff: compactDiffForApproval(diffSim),
            intent,
            intentHash: resolvedIntentHash,
            planGraph,
            wysiwys: liveWysiwys,
            ttlSeconds: livePol.approval_ttl_seconds,
            now,
          });
          return {
            status: 'pending_approval',
            approval_id: enq.record.approval_id,
            userOpHash: hash,
            expires_at: enq.record.expires_at,
            triggers: liveTriggers,
            reason: liveReason,
            summaryHash: enq.record.wysiwys_summary_hash || liveWysiwys.summaryHash,
            wysiwysSummary: enq.record.wysiwys_summary || liveWysiwys.summaryText,
          };
        }
        if (existingApr.status === 'expired') {
          throw new Error(`Approval ${existingApr.approval_id} has expired. Rebuild a fresh UserOp.`);
        }
        if (existingApr.status === 'rejected') {
          throw new Error(`Approval ${existingApr.approval_id} was rejected by an operator.`);
        }
        if (existingApr.submitted_at) {
          throw new Error(`Approval ${existingApr.approval_id} was already used for a live submission (replay blocked).`);
        }
        verifyApprovalWysiwys(existingApr, {
          expectedSummaryHash: expectedSummaryHash || liveWysiwys.summaryHash,
          op,
          chainId: chain,
          simulationDiff: diffSim,
          planGraph,
        });
        liveApprovalId = existingApr.approval_id;
      }
      const held = reserveSpend(op, hash, livePol, false, { ...spendCtx, approved: liveNeedsApproval });
      if (held) throw new Error(held);
    }
    const sim = await simulateHandleOps(op, from);
    if (!isLive) {
      const bound = getBoundIntent(hash);
      let dryIntent = null;
      if (rawIntent != null) {
        dryIntent = normalizeIntent(rawIntent);
        resolvedIntentHash = intentHashOf(dryIntent);
        if (bound && bound.intentHash !== resolvedIntentHash) {
          throw new Error('intent mismatch: provided intent does not match the intent already bound to this userOpHash.');
        }
      } else if (bound) {
        dryIntent = bound.intent;
        resolvedIntentHash = bound.intentHash;
      }
      if (!skipSimulation) {
        diffSim = await simulateStateDiff(op, {
          intent: dryIntent,
          requireSimulation: false,
          jrpcFn,
        });
      }
      if (diffSim && diffSim.supported && !diffSim.ok) {
        recordAuditSafe({
          event: 'SUBMIT_DRY_RUN',
          chain_id: chain,
          account: op.sender,
          user_op_hash: hash,
          actor: `${payer.role}:${from}`,
          decision: 'FAIL',
          result: 'failed',
          details: { simulation: diffSim.error },
        });
        try {
          evaluateAnomalies({ policy: loadPolicy(policyOpts), now });
        } catch {
        }
        return {
          dry_run: true,
          simulationOk: false,
          userOpHash: hash,
          simulation: diffSim.error,
          stateDiffSummary: formatStateDiffSummary(diffSim),
          gasPayer: payer.role,
          from,
        };
      }
      if (sim.ok) {
        markDryRun(hash, {
          stateDiffHash: diffSim && diffSim.diff ? diffSim.diff.stateDiffHash : '',
          intentHash: resolvedIntentHash,
        });
      }
      recordAuditSafe({
        event: 'SUBMIT_DRY_RUN',
        chain_id: chain,
        account: op.sender,
        user_op_hash: hash,
        actor: `${payer.role}:${from}`,
        decision: sim.ok ? 'PASS' : 'FAIL',
        result: sim.ok ? 'ok' : 'reverted',
        details: {
          simulation: sim.text,
          state_diff_hash: (diffSim && diffSim.diff && diffSim.diff.stateDiffHash) || '',
        },
      });
      if (!sim.ok) {
        try {
          evaluateAnomalies({ policy: loadPolicy(policyOpts), now });
        } catch {
        }
      }
      return {
        dry_run: true,
        simulationOk: sim.ok,
        userOpHash: hash,
        simulation: sim.text,
        stateDiffSummary: diffSim ? formatStateDiffSummary(diffSim) : '',
        gasPayer: payer.role,
        from,
      };
    }
    if (!sim.ok) {
      const simPrefund = requiredPrefund(
        BigInt(op.callGasLimit || 0n),
        BigInt(op.verificationGasLimit || 0n),
        BigInt(op.preVerificationGas || 0n),
        BigInt(op.maxFeePerGas || 0n),
      );
      try {
        recordRevertedGas(blacksmithHome(), {
          opHash: hash,
          gasWei: simPrefund,
          chainId: chain,
          session: spendCtx.session,
          namespace: ns,
          reason: sim.text,
          now,
        });
      } catch {
      }
      recordAuditSafe({
        event: 'SIMULATION',
        chain_id: chain,
        account: op.sender,
        user_op_hash: hash,
        policy_hash: (livePol && livePol.policyHash) || '',
        actor: `${payer.role}:${from}`,
        decision: 'FAIL',
        result: 'reverted',
        details: { stage: 'submit_live', simulation: sim.text },
      });
      evaluateAnomalies({ policy: livePol, now });
      throw new Error('Live submit blocked: ' + sim.text);
    }
    const nonceAgain = word(await call(ENTRY_POINT, encodeGetNonce(op.sender)));
    if (nonceAgain !== BigInt(op.nonce)) {
      throw new Error(`Nonce changed after simulation (draft ${op.nonce}, chain ${nonceAgain}). Abort — rebuild and re-sign.`);
    }
    const cid2 = Number(await jrpc(getRpcUrl(), 'eth_chainId', [], 8000));
    if (cid2 !== Number(chain)) throw new Error(`RPC chainId changed to ${cid2} before broadcast.`);
    const [txNonce, block, gasHex] = await Promise.all([
      jrpc(getRpcUrl(), 'eth_getTransactionCount', [from, 'pending']),
      jrpc(getRpcUrl(), 'eth_getBlockByNumber', ['latest', false]),
      jrpc(getRpcUrl(), 'eth_estimateGas', [{ from, to: ENTRY_POINT, data: encodeHandleOps(op, from) }]).catch((e) => {
        const m = String((e && e.message) || '');
        if (/revert|insufficient funds/i.test(m)) throw new Error('Live submit blocked: ' + m);
        return '0x0';
      }),
    ]);
    const fees = feesFromBlock(block);
    const outerGasLimit = outerHandleOpsGas(op, gasHex);
    const outerGasWei = outerGasLimit * fees.maxFeePerGas;
    const baseFeePerGas = block && block.baseFeePerGas != null ? word(block.baseFeePerGas) : null;
    let relayerBalanceWei = null;
    if (livePol && livePol.gas_limits && livePol.gas_limits.min_relayer_balance_wei != null) {
      const balHex = await jrpc(getRpcUrl(), 'eth_getBalance', [from, 'latest']);
      relayerBalanceWei = word(balHex);
      if (relayerBalanceWei < livePol.gas_limits.min_relayer_balance_wei) {
        throw new Error(
          `Live submit blocked: relayer balance ${relayerBalanceWei} wei is below gas_limits.min_relayer_balance_wei ${livePol.gas_limits.min_relayer_balance_wei}.`,
        );
      }
    }
    if (livePol && livePol.gas_limits) {
      const gl = livePol.gas_limits;
      if (gl.max_priority_fee_gwei_wei != null && fees.maxPriorityFeePerGas > gl.max_priority_fee_gwei_wei) {
        throw new Error(
          `Live submit blocked: outer tx maxPriorityFeePerGas ${fees.maxPriorityFeePerGas} wei exceeds gas_limits.max_priority_fee_gwei (${gl.max_priority_fee_gwei} gwei).`,
        );
      }
      if (gl.max_base_fee_gwei_wei != null && baseFeePerGas != null && baseFeePerGas > gl.max_base_fee_gwei_wei) {
        throw new Error(
          `Live submit blocked: block baseFeePerGas ${baseFeePerGas} wei exceeds gas_limits.max_base_fee_gwei (${gl.max_base_fee_gwei} gwei).`,
        );
      }
    }
    const txArgs = {
      chainId: Number(chain),
      nonce: word(txNonce),
      maxPriorityFeePerGas: fees.maxPriorityFeePerGas,
      maxFeePerGas: fees.maxFeePerGas,
      gas: outerGasLimit,
      to: ENTRY_POINT,
      value: 0n,
      data: encodeHandleOps(op, from),
    };
    let raw;
    if (payer.role === 'relayer') {
      requireUnlockedRelayer();
      raw = withRelayerPasswordFile((pw) => castMktx(relayerKeystorePath(), pw, txArgs));
    } else {
      requireUnlockedOwner();
      raw = withPasswordFile((pw) => castMktx(keystorePath(), pw, txArgs));
    }
    const localTxHash = keccak256(raw);
    const booked = reserveSpend(
      op,
      hash,
      loadPolicyChecked(policyOpts, {
        stage: 'submit_live_commit',
        account: op.sender,
        chainId: chain != null ? Number(chain) : null,
        actor: `${payer.role}:${from}`,
        namespace: ns,
        now,
      }),
      true,
      {
        ...spendCtx,
        approved: liveNeedsApproval,
        relayerGasWei: outerGasWei,
        baseFeePerGas,
        relayerBalanceWei,
        now,
      },
    );
    if (booked) throw new Error('Live submit blocked: ' + booked);
    if (liveNeedsApproval) {
      const claimedApr = claimApprovalForSubmit(hash, {
        actor: `${payer.role}:${from}`,
        txHash: localTxHash,
        op,
        chainId: chain,
        simulationDiff: diffSim,
        planGraph,
        now,
      });
      if (!claimedApr) throw new Error(`Live submit blocked: approval ${liveApprovalId} is not valid.`);
      liveApprovalId = claimedApr.approval_id;
    }
    const txHash = await jrpc(getRpcUrl(), 'eth_sendRawTransaction', [raw]);
    recordAuditSafe({
      event: 'SUBMIT_LIVE',
      chain_id: chain,
      account: op.sender,
      user_op_hash: hash,
      approval_id: liveApprovalId || (storedMeta && storedMeta.approvalId) || '',
      tx_hash: txHash,
      policy_hash: (livePol && livePol.policyHash) || '',
      actor: `${payer.role}:${from}`,
      namespace: ns,
      decision: liveNeedsApproval ? 'APPROVED' : 'ALLOW',
      result: 'ok',
      details: { gas_payer: payer.role, from },
    });
    evaluateAnomalies({ policy: livePol, now });
    return {
      live: true,
      userOpHash: hash,
      txHash,
      tx: localTxHash,
      gasPayer: payer.role,
      from,
      ...(liveApprovalId ? { approval_id: liveApprovalId } : {}),
    };
  } finally {
    if (releaseLive) releaseLive();
  }
}

export function opJson(op) {
  return JSON.stringify(
    {
      sender: op.sender,
      nonce: hex(op.nonce),
      initCode: op.initCode,
      callData: op.callData,
      callGasLimit: hex(op.callGasLimit),
      verificationGasLimit: hex(op.verificationGasLimit),
      preVerificationGas: hex(op.preVerificationGas),
      maxFeePerGas: hex(op.maxFeePerGas),
      maxPriorityFeePerGas: hex(op.maxPriorityFeePerGas),
      paymasterAndData: op.paymasterAndData,
      signature: '0x',
    },
    null,
    2,
  );
}

export function encodeSessionDisableCall(sessionKey) {
  const body = strip(encodeSessionDisableKey(sessionKey));
  const pad = (64 - (body.length % 64)) % 64;
  return '0x8fc925aa' + BigInt(32).toString(16).padStart(64, '0') + BigInt(body.length / 2).toString(16).padStart(64, '0') + body + '0'.repeat(pad);
}
