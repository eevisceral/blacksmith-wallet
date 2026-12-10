/**
 * Unified Browser UI for Post-Quantum Protected Accounts (W08–W10).
 * Zero PQ secrets in the browser. Direct outer-payer submission via connected wallet.
 */

import {
  ENTRY_POINT,
  PLACEHOLDER_ECDSA,
  encodeGetNonce,
  encodeGetUserOpHash,
  encodeHandleOps,
  hashUserOp,
  isAddress,
  packSudoSignature,
  parseAmt,
  requiredPrefund,
} from './kernel.mjs';
import { feesFromBlock, opGas, outerHandleOpsGas } from './gas.mjs';
import { executionRevert, getRpcUrl, jrpc } from './rpc.mjs';
import { $, esc, fmtAmt, hex, word } from './util.mjs';
import { readAccount } from './account.mjs';
import {
  CHANGE_MASK,
  ETHEREUM_L1_CHAIN_ID,
  GAS_BOUNDS,
  OP_KIND,
  OP_KIND_NAME,
  PROTOCOL_VERSION,
  ROLE,
  TIMING,
} from '../pq-protocol/constants.mjs';
import {
  bytesToHex,
  computeOperationId,
  encodeOperation,
  encodePossessionMessage,
  encodeSetupChallenge,
  normalizeAddress,
  normalizeBytes32,
} from '../pq-protocol/codec.mjs';
import {
  encodeCreateVaultCall,
  encodeEnvelopeCall,
  encodeExpireRecoveryCall,
  encodeFinalizeRecoveryCall,
} from '../pq-protocol/abi.mjs';
import { FIRST_RELEASE_PROFILE_ID } from '../pq-protocol/manifest.mjs';
import {
  EVIDENCE_STATE,
  checkGasBounds,
  evaluateChainEvidence,
  inspectVaultAtPinnedBlock,
} from '../pq-protocol/evidence.mjs';
import {
  DEFAULT_SIGNER_URL,
  downloadJsonFile,
  handoffToSignerDaemon,
  parseSignedEnvelopeText,
  pingSignerDaemon,
} from './pq-bridge.mjs';
import { loadPqJournal, loadPqPrefs, savePqPrefs, upsertPqJournalEntry } from './pq-state.mjs';
import {
  clearMigrationJournal,
  loadMigrationJournal,
  planV1Migration,
  saveMigrationJournal,
} from './pq-migrate.mjs';

let ctx = null;
let currentInfo = null;
let lastDraft = null;
let lastEnvelope = null;
let lastMigPlan = null;

function rpcCall(method, params) {
  const url = ctx.getRpcUrl();
  if (!url) throw new Error('No RPC URL available.');
  return jrpc(url, method, params);
}

function setBadge(state) {
  const el = $('pqEvBadge');
  if (!el) return;
  el.textContent = state || 'Unchecked';
  el.dataset.state = (state || '').toLowerCase();
}

function renderJournal(vault) {
  const ul = $('pqJournal');
  if (!ul) return;
  const rows = loadPqJournal(vault);
  if (!rows.length) {
    ul.innerHTML = '<li class="muted">No PQ operations recorded for this vault yet.</li>';
    return;
  }
  ul.innerHTML = rows
    .slice(0, 12)
    .map(
      (r) =>
        `<li class="pq-jrow"><span class="mono">${esc(r.kind || 'OP')}</span><span>${esc(r.status || 'draft')}</span><span class="mono muted">${esc((r.txHash || r.id || '').slice(0, 14))}…</span></li>`
    )
    .join('');
}

function renderVaultInfo(info) {
  currentInfo = info;
  const chainId = ctx.getChainId();
  $('pqBaseWarn').hidden = chainId === 1;
  setBadge(info ? info.evidence.state : chainId === 1 ? 'Unchecked' : 'Disputed');

  const out = $('pqStateOut');
  const recBox = $('pqReceiveBox');
  const claim = $('pqClaim');
  const recActs = $('pqRecActions');

  if (!info) {
    out.textContent = 'Enter an Ethereum L1 PQVault address and click Inspect, or deploy a new vault below.';
    recBox.hidden = true;
    claim.hidden = true;
    recActs.hidden = true;
    return;
  }

  const lines = [
    `Vault: ${info.vault}`,
    `Deployed: ${info.deployed ? 'yes' : 'no'} · Evidence: ${info.evidence.state} (block ${info.evidence.blockNumber ?? '-'}, finalized ${info.evidence.finalizedNumber ?? '-'})`,
  ];
  if (info.evidence.reasons.length) lines.push(`Notes: ${info.evidence.reasons.join(' ')}`);

  if (info.deployed && info.state) {
    lines.push(`Balance: ${fmtAmt(info.balanceWei, 18)} ETH`);
    lines.push(`Epoch: ${info.state.epoch} · Seq ordinary=${info.state.ordinarySeq} control=${info.state.controlSeq} recovery=${info.state.recoverySeq}`);
    lines.push(`Daily PK fp: ${info.state.dailyPkFingerprint.slice(0, 18)}…`);
    lines.push(`Recovery PK fp: ${info.state.recoveryPkFingerprint.slice(0, 18)}…`);
    lines.push(`Verifier: ${info.verifier}`);
    lines.push(`ProfileId: ${info.profileId}`);
    if (info.state.recoveryActive && info.pending) {
      lines.push(
        `RECOVERY ACTIVE (PAY/VOID/ROTATE frozen): pendingId=${info.pending.pendingId} · eligibleAt=${info.pending.eligibleAt} · expiresAt=${info.pending.expiresAt}`
      );
      recActs.hidden = false;
      $('pqPendingIdIn').value = info.pending.pendingId;
    } else {
      lines.push('Pending recovery: none');
      recActs.hidden = true;
    }
    const verified = chainId === 1 && info.evidence.state === EVIDENCE_STATE.VERIFIED;
    claim.hidden = !verified;
    recBox.hidden = !verified;
    if (verified) $('pqReceiveAddr').textContent = info.vault;
  } else {
    claim.hidden = true;
    recBox.hidden = true;
    recActs.hidden = true;
    lines.push('Do not fund an undeployed vault address. Deploy and verify finality first.');
  }
  out.textContent = lines.join('\n');
  renderJournal(info.vault);
}

async function inspectVault() {
  if (ctx.getChainId() !== 1) {
    renderVaultInfo(null);
    ctx.setStatus('PQ Protected Accounts are Ethereum L1 (chain 1) only. Switch network to Ethereum.', 'err');
    return;
  }
  const rawVault = $('pqVaultIn').value.trim();
  if (!isAddress(rawVault)) {
    ctx.setStatus('Enter a valid PQVault address (0x + 40 hex).', 'err');
    return;
  }
  const prefs = savePqPrefs({
    vault: rawVault,
    expectedCodeHash: $('pqCodeHashIn').value.trim(),
  });
  ctx.setStatus('Inspecting PQVault at pinned L1 block…', 'busy');
  const info = await inspectVaultAtPinnedBlock(rpcCall, rawVault, {
    expectedCodeHash: prefs.expectedCodeHash || null,
    priorFinalized: prefs.priorFinalized || null,
    exclusiveRpc: ctx.isExclusiveRpc(),
  });
  if (info.evidence.state === EVIDENCE_STATE.VERIFIED && info.evidence.finalizedHash) {
    savePqPrefs({
      priorFinalized: { number: info.evidence.finalizedNumber, hash: info.evidence.finalizedHash },
    });
  }
  renderVaultInfo(info);
  ctx.setStatus(`PQVault inspected (${info.evidence.state}).`, info.evidence.state === EVIDENCE_STATE.VERIFIED ? 'ok' : 'err');
}

function toggleDraftFields() {
  const kind = $('pqOpKind').value;
  $('pqPayFields').hidden = kind !== 'PAY';
  $('pqKeyFields').hidden = kind !== 'ROTATE' && kind !== 'START_RECOVERY' && kind !== 'SETUP';
  $('pqMaskField').hidden = kind !== 'ROTATE';
  $('pqCancelField').hidden = kind !== 'CANCEL_RECOVERY';
  $('pqSetupField').hidden = kind !== 'SETUP';
}

function draftRequest() {
  const kind = $('pqOpKind').value;
  const vault = normalizeAddress($('pqVaultIn').value.trim());
  const now = Math.floor(Date.now() / 1000);

  if (kind === 'SETUP') {
    const factory = normalizeAddress($('pqFactoryIn').value.trim());
    const challenge = normalizeBytes32($('pqChallengeIn').value.trim());
    const role = Number($('pqSetupRole').value);
    const bytes = encodeSetupChallenge({
      chainId: ETHEREUM_L1_CHAIN_ID,
      factory,
      profileId: FIRST_RELEASE_PROFILE_ID,
      vault,
      dailyPk: normalizeBytes32($('pqNewDailyIn').value.trim()),
      recoveryPk: normalizeBytes32($('pqNewRecoveryIn').value.trim()),
      challenge,
      role,
    });
    const out = { kind: 'BKVSE001', role, messageHex: bytesToHex(bytes) };
    lastDraft = { kind: 'BKVSE001', payload: out };
    $('pqDraftOut').value = JSON.stringify(out, null, 2);
    ctx.setStatus('Drafted BKVSE001 setup challenge (never accepted onchain).', 'ok');
    return;
  }

  const opKind = OP_KIND[kind];
  const keyEpoch = currentInfo?.state ? currentInfo.state.epoch : BigInt($('pqEpochIn').value || '0');
  const defaultSeq = currentInfo?.state
    ? opKind === OP_KIND.PAY || opKind === OP_KIND.VOID
      ? currentInfo.state.ordinarySeq
      : opKind === OP_KIND.ROTATE
        ? currentInfo.state.controlSeq
        : opKind === OP_KIND.START_RECOVERY
          ? currentInfo.state.recoverySeq
          : currentInfo.pending?.startSeq ?? 0n
    : BigInt($('pqSeqIn').value || '0');
  const sequence = $('pqSeqIn').value.trim() ? BigInt($('pqSeqIn').value.trim()) : defaultSeq;
  const span =
    opKind === OP_KIND.PAY || opKind === OP_KIND.VOID
      ? BigInt(TIMING.ORDINARY_DEFAULT_WINDOW_SEC)
      : BigInt(TIMING.MGMT_DEFAULT_WINDOW_SEC);

  const op = {
    opKind,
    chainId: ETHEREUM_L1_CHAIN_ID,
    vault,
    profileId: FIRST_RELEASE_PROFILE_ID,
    keyEpoch,
    sequence,
    validFrom: BigInt(now),
    validUntil: BigInt(now) + span,
  };

  if (opKind === OP_KIND.PAY) {
    const rawLegs = $('pqLegsIn')
      .value.split('\n')
      .map((l) => l.trim())
      .filter(Boolean);
    if (!rawLegs.length) throw new Error('Enter 1..8 PAY legs as "0xRecipient, amountETH" (one per line).');
    op.legs = rawLegs.map((line, i) => {
      const parts = line.split(/[,\s]+/).filter(Boolean);
      if (parts.length < 2) throw new Error(`Leg ${i + 1}: expected "0xRecipient, amountETH".`);
      return { recipient: normalizeAddress(parts[0]), amount: parseAmt(parts[1], 18) };
    });
  } else if (opKind === OP_KIND.ROTATE) {
    op.changeMask = Number($('pqChangeMask').value);
    op.newDailyPk = normalizeBytes32($('pqNewDailyIn').value.trim());
    op.newRecoveryPk = normalizeBytes32($('pqNewRecoveryIn').value.trim());
  } else if (opKind === OP_KIND.START_RECOVERY) {
    op.newDailyPk = normalizeBytes32($('pqNewDailyIn').value.trim());
    op.newRecoveryPk = normalizeBytes32($('pqNewRecoveryIn').value.trim());
  } else if (opKind === OP_KIND.CANCEL_RECOVERY) {
    op.pendingId = normalizeBytes32($('pqPendingIdIn').value.trim());
  }

  const opBytes = encodeOperation(op);
  const opHex = bytesToHex(opBytes);
  const operationId = computeOperationId(opBytes);
  const intent = { version: PROTOCOL_VERSION, operationId, opHex, createdAt: now };

  const possession = [];
  if (opKind === OP_KIND.ROTATE) {
    if (op.changeMask & CHANGE_MASK.DAILY) {
      possession.push({ role: 1, hex: bytesToHex(encodePossessionMessage(ROLE.DAILY, opBytes)) });
    }
    if (op.changeMask & CHANGE_MASK.RECOVERY) {
      possession.push({ role: 2, hex: bytesToHex(encodePossessionMessage(ROLE.RECOVERY, opBytes)) });
    }
  } else if (opKind === OP_KIND.START_RECOVERY) {
    possession.push({ role: 1, hex: bytesToHex(encodePossessionMessage(ROLE.DAILY, opBytes)) });
    possession.push({ role: 2, hex: bytesToHex(encodePossessionMessage(ROLE.RECOVERY, opBytes)) });
  }

  lastDraft = { kind: 'BKVLT001', intent, possession };
  $('pqDraftOut').value = JSON.stringify({ intent, possessionMessages: possession }, null, 2);
  upsertPqJournalEntry(vault, { id: operationId, kind: OP_KIND_NAME[opKind], status: 'draft' });
  renderJournal(vault);
  ctx.setStatus(`Drafted ${OP_KIND_NAME[opKind]} (${operationId.slice(0, 12)}…). Hand off to local signer.`, 'ok');
}

async function sendToLocalSigner() {
  if (!lastDraft) throw new Error('Draft a request first.');
  const url = $('pqSignerUrl').value.trim() || DEFAULT_SIGNER_URL;
  const bearerToken = $('pqSignerToken') ? $('pqSignerToken').value.trim() : '';
  if (!bearerToken) {
    throw new Error('Enter the session Bearer token printed by blacksmith-signer daemon.');
  }
  savePqPrefs({ signerUrl: url });
  ctx.setStatus('Connecting to localhost signer daemon…', 'busy');
  const health = await pingSignerDaemon(url, { bearerToken });
  if (!health.ok) {
    throw new Error(`Local signer daemon not reachable or unauthorized at ${url} (${health.status || 'network'}).`);
  }
  const res = await handoffToSignerDaemon(
    url,
    lastDraft.kind === 'BKVLT001' ? lastDraft.intent : lastDraft.payload,
    { kind: lastDraft.kind, bearerToken }
  );
  if (lastDraft.kind === 'BKVLT001') {
    lastEnvelope = res;
    $('pqSignedIn').value = JSON.stringify(res, null, 2);
    upsertPqJournalEntry(res.decoded.vault, {
      id: res.operationId,
      kind: OP_KIND_NAME[res.decoded.opKind],
      status: 'approved',
    });
    renderJournal(res.decoded.vault);
    ctx.setStatus('Received verified SignedEnvelope from local signer. Ready to submit.', 'ok');
  } else {
    $('pqSignedIn').value = JSON.stringify(res, null, 2);
    ctx.setStatus('Received setup signature from local signer.', 'ok');
  }
}

async function ensureVerifiedEvidence(vaultAddr) {
  const prefs = loadPqPrefs();
  if (vaultAddr) {
    const info = await inspectVaultAtPinnedBlock(rpcCall, vaultAddr, {
      expectedCodeHash: prefs.expectedCodeHash || null,
      priorFinalized: prefs.priorFinalized || null,
      exclusiveRpc: ctx.isExclusiveRpc(),
    });
    renderVaultInfo(info);
    if (!info.deployed) {
      throw new Error(`PQVault ${vaultAddr} is not deployed on Ethereum L1.`);
    }
    if (info.evidence.state !== EVIDENCE_STATE.VERIFIED) {
      throw new Error(`Refused: chain evidence is ${info.evidence.state}. Refresh to Verified L1 first.`);
    }
    return info.evidence;
  }
  const [chainHex, latestBlock, finalizedBlock] = await Promise.all([
    rpcCall('eth_chainId', []),
    rpcCall('eth_getBlockByNumber', ['latest', false]).catch(() => null),
    rpcCall('eth_getBlockByNumber', ['finalized', false]).catch(() => null),
  ]);
  const ev = evaluateChainEvidence({
    chainId: chainHex,
    latestBlock,
    finalizedBlock,
    priorFinalized: prefs.priorFinalized || null,
    exclusiveRpc: ctx.isExclusiveRpc(),
  });
  if (ev.state !== EVIDENCE_STATE.VERIFIED) {
    throw new Error(`Refused: chain evidence is ${ev.state}. Refresh to Verified L1 first.`);
  }
  return ev;
}

async function submitOuterTx(to, calldata, opKindForCap, journalMeta) {
  if (ctx.getChainId() !== 1) throw new Error('Switch to Ethereum L1 (chain 1) before submitting.');
  const eoa = ctx.getEoa();
  const provider = ctx.getProvider();
  if (!eoa || !provider) throw new Error('Connect an outer-payer wallet first.');

  const targetVault = journalMeta && journalMeta.vault ? journalMeta.vault : null;
  if (
    !currentInfo ||
    (targetVault && currentInfo.vault !== targetVault) ||
    currentInfo.evidence.state !== EVIDENCE_STATE.VERIFIED
  ) {
    ctx.setStatus('Verifying Ethereum L1 chain evidence…', 'busy');
    await ensureVerifiedEvidence(targetVault);
  }

  ctx.setStatus('Simulating PQ transaction before wallet prompt…', 'busy');
  await rpcCall('eth_call', [{ from: eoa, to, data: calldata }, 'latest']);
  const estHex = await rpcCall('eth_estimateGas', [{ from: eoa, to, data: calldata }]);
  const estGas = BigInt(estHex);
  let ceiling = GAS_BOUNDS.BUDGET_DEPLOY_GAS;
  let requiredGas = estGas;
  if (opKindForCap) {
    const bounds = checkGasBounds(opKindForCap, calldata, estGas);
    ceiling = bounds.effectiveCeiling;
    requiredGas = bounds.estimatedGas > bounds.floorGas ? bounds.estimatedGas : bounds.floorGas;
    if (!bounds.withinBounds) {
      throw new Error(`Estimated gas ${estGas} (EIP-7623 floor ${bounds.floorGas}) exceeds ceiling ${ceiling}.`);
    }
  } else if (estGas > ceiling) {
    throw new Error(`Estimated gas ${estGas} exceeds ceiling ${ceiling}.`);
  }
  const gasLimit = requiredGas + 80_000n > ceiling ? ceiling : requiredGas + 80_000n;
  const txHash = await provider.request({
    method: 'eth_sendTransaction',
    params: [{ from: eoa, to, data: calldata, gas: hex(gasLimit) }],
  });
  if (journalMeta && journalMeta.vault && journalMeta.id) {
    upsertPqJournalEntry(journalMeta.vault, { ...journalMeta, status: 'submitted', txHash });
    renderJournal(journalMeta.vault);
  }
  ctx.setStatus(`Submitted outer tx ${txHash.slice(0, 12)}…`, 'ok');
  return txHash;
}

async function submitSignedEnvelope() {
  const env = parseSignedEnvelopeText($('pqSignedIn').value);
  lastEnvelope = env;
  const { method, calldata } = encodeEnvelopeCall(env);
  await submitOuterTx(env.decoded.vault, calldata, env.decoded.opKind, {
    vault: env.decoded.vault,
    id: env.operationId,
    kind: `PQVault.${method}`,
  });
}

async function submitPermissionlessRecovery(mode) {
  const vault = normalizeAddress($('pqVaultIn').value.trim());
  const pid = normalizeBytes32($('pqPendingIdIn').value.trim());
  const calldata = mode === 'finalize' ? encodeFinalizeRecoveryCall(pid) : encodeExpireRecoveryCall(pid);
  await submitOuterTx(vault, calldata, OP_KIND.PAY, {
    vault,
    id: `${mode}-${pid.slice(0, 14)}`,
    kind: mode === 'finalize' ? 'finalizeRecovery' : 'expireRecovery',
  });
}

async function deployNewVault() {
  const factory = normalizeAddress($('pqFactoryIn').value.trim());
  savePqPrefs({ factory });
  const dailyPk = normalizeBytes32($('pqDeployDailyIn').value.trim());
  const recoveryPk = normalizeBytes32($('pqDeployRecoveryIn').value.trim());
  const salt = normalizeBytes32($('pqDeploySaltIn').value.trim());
  const calldata = encodeCreateVaultCall(dailyPk, recoveryPk, salt);
  await submitOuterTx(factory, calldata, null, null);
}

async function planMigration() {
  if (ctx.getChainId() !== 1) throw new Error('Legacy V1 migration requires Ethereum L1 (chain 1).');
  const eoa = ctx.getEoa();
  if (!eoa) throw new Error('Connect your V1 owner wallet first.');
  if (!currentInfo || !currentInfo.deployed) throw new Error('Inspect a deployed Ethereum L1 PQVault first.');

  ctx.setStatus('Planning V1 Kernel -> PQVault migration…', 'busy');
  const legacy = await readAccount(eoa);
  const block = await rpcCall('eth_getBlockByNumber', ['latest', false]);
  const fees = feesFromBlock(block || {});
  const g = opGas(1);
  const prefund = requiredPrefund(g.callGasLimit, g.verificationGasLimit, g.preVerificationGas, fees.maxFeePerGas);
  const testEth = $('pqMigTest').checked ? parseAmt('0.001', 18) : 0n;
  const existing = loadMigrationJournal(1, legacy.picked.aa, currentInfo.vault);
  if (existing && existing.steps) {
    let changed = false;
    for (const st of Object.values(existing.steps)) {
      if (st && st.status === 'submitted' && st.txHash) {
        const rcpt = await rpcCall('eth_getTransactionReceipt', [st.txHash]).catch(() => null);
        if (rcpt && rcpt.status === '0x1') {
          st.status = 'confirmed';
          changed = true;
        } else if (rcpt && rcpt.status === '0x0') {
          st.status = 'reverted';
          changed = true;
        }
      }
    }
    if (changed) saveMigrationJournal(1, legacy.picked.aa, currentInfo.vault, existing);
  }

  const plan = planV1Migration({
    chainId: 1,
    legacyAa: legacy.picked.aa,
    legacyDeployed: legacy.picked.deployed,
    legacyImpl: legacy.impl,
    legacyEthWei: legacy.eth,
    legacyDepositWei: legacy.deposit,
    destVault: currentInfo.vault,
    destDeployed: currentInfo.deployed,
    destEvidenceState: currentInfo.evidence.state,
    prefundWei: prefund,
    testTransferWei: testEth,
    existingJournal: existing,
  });
  lastMigPlan = plan;
  renderMigrationPlan(plan);
}

function renderMigrationPlan(plan) {
  const box = $('pqMigOut');
  const runBtn = $('pqMigRun');
  if (!plan || !plan.ok) {
    box.textContent = plan?.reason || 'Migration plan unavailable.';
    runBtn.disabled = true;
    return;
  }
  const lines = [
    `Legacy V1 Kernel (${plan.kernelVersion}, ${plan.canBatch ? 'batch-capable' : '0.2.1 single-leg only'}): ${plan.legacyAa}`,
    `Destination PQVault: ${plan.destVault}`,
    `Legacy ETH: ${fmtAmt(BigInt(plan.legacyEthWei), 18)} ETH · EntryPoint Deposit: ${fmtAmt(BigInt(plan.legacyDepositWei), 18)} ETH`,
    '',
    'Steps:',
    ...plan.steps.map(
      (s, i) => `  ${i + 1}. [${s.status}] ${s.label} — ${fmtAmt(BigInt(s.amountWei), 18)} ETH${s.txHash ? ` (${s.txHash.slice(0, 12)}…)` : ''}`
    ),
    '',
    ...plan.caveats,
  ];
  box.textContent = lines.join('\n');
  runBtn.disabled = !plan.nextStep;
  runBtn.textContent = plan.nextStep ? `Execute step: ${plan.nextStep.label}` : 'Migration complete';
}

async function executeNextMigrationStep() {
  if (!lastMigPlan || !lastMigPlan.ok || !lastMigPlan.nextStep) return;
  const step = lastMigPlan.nextStep;
  const eoa = ctx.getEoa();
  const provider = ctx.getProvider();
  if (!eoa || !provider) throw new Error('Connect wallet first.');

  ctx.setStatus(`Preparing V1 UserOp for ${step.label}…`, 'busy');
  const [nonceHex, block] = await Promise.all([
    rpcCall('eth_call', [{ to: ENTRY_POINT, data: encodeGetNonce(lastMigPlan.legacyAa) }, 'latest']),
    rpcCall('eth_getBlockByNumber', ['latest', false]),
  ]);
  const fees = feesFromBlock(block || {});
  const nCalls = step.kind === 'batch' ? 2 : 1;
  const gas = opGas(nCalls);
  const op = {
    sender: lastMigPlan.legacyAa,
    nonce: word(nonceHex),
    initCode: '0x',
    callData: step.callData,
    callGasLimit: gas.callGasLimit,
    verificationGasLimit: gas.verificationGasLimit,
    preVerificationGas: gas.preVerificationGas,
    maxFeePerGas: fees.maxFeePerGas,
    maxPriorityFeePerGas: fees.maxPriorityFeePerGas,
    paymasterAndData: '0x',
    signature: packSudoSignature(PLACEHOLDER_ECDSA),
  };

  const innerErr = await executionRevert(lastMigPlan.legacyAa, op.callData);
  if (innerErr) throw new Error(`Migration step simulation reverted: ${innerErr}`);

  const localHash = hashUserOp(op, 1);
  const nodeHash = await rpcCall('eth_call', [{ to: ENTRY_POINT, data: encodeGetUserOpHash(op) }, 'latest']);
  if (String(nodeHash).toLowerCase() !== localHash.toLowerCase()) {
    throw new Error('EntryPoint getUserOpHash disagreed with local hash — refusing to sign.');
  }

  const sig = await provider.request({ method: 'personal_sign', params: [localHash, eoa] });
  op.signature = packSudoSignature(sig);
  const handleData = encodeHandleOps(op, eoa);
  await rpcCall('eth_call', [{ from: eoa, to: ENTRY_POINT, data: handleData }, 'latest']);
  const estHex = await rpcCall('eth_estimateGas', [{ from: eoa, to: ENTRY_POINT, data: handleData }]);
  const outerGas = outerHandleOpsGas(gas, estHex);
  const txHash = await provider.request({
    method: 'eth_sendTransaction',
    params: [{ from: eoa, to: ENTRY_POINT, data: handleData, gas: hex(outerGas) }],
  });

  const journal = loadMigrationJournal(1, lastMigPlan.legacyAa, lastMigPlan.destVault) || { steps: {} };
  journal.steps[step.id] = { status: 'submitted', txHash, updatedAt: Math.floor(Date.now() / 1000) };
  saveMigrationJournal(1, lastMigPlan.legacyAa, lastMigPlan.destVault, journal);
  ctx.setStatus(`Migration step submitted (${txHash.slice(0, 12)}…). Click Plan V1 Migration after confirmation to reconcile.`, 'ok');
  await planMigration();
}

export function initPqUi(api) {
  ctx = api;
  const prefs = loadPqPrefs();
  if ($('pqVaultIn')) $('pqVaultIn').value = prefs.vault || '';
  if ($('pqFactoryIn')) $('pqFactoryIn').value = prefs.factory || '';
  if ($('pqCodeHashIn')) $('pqCodeHashIn').value = prefs.expectedCodeHash || '';
  if ($('pqSignerUrl')) $('pqSignerUrl').value = prefs.signerUrl || DEFAULT_SIGNER_URL;

  $('pqOpKind').onchange = toggleDraftFields;
  toggleDraftFields();

  $('pqInspectBtn').onclick = () => inspectVault().catch((e) => ctx.setStatus(e.message || 'Inspect failed.', 'err'));
  $('pqDraftBtn').onclick = () => {
    try {
      draftRequest();
    } catch (e) {
      ctx.setStatus(e.message || 'Draft failed.', 'err');
    }
  };
  $('pqHandoffBtn').onclick = () => sendToLocalSigner().catch((e) => ctx.setStatus(e.message || 'Signer handoff failed.', 'err'));
  $('pqExportBtn').onclick = () => {
    if (!lastDraft) {
      ctx.setStatus('Draft a request before exporting.', 'err');
      return;
    }
    const payload = lastDraft.kind === 'BKVLT001' ? lastDraft.intent : lastDraft.payload;
    downloadJsonFile(payload, `blacksmith-${lastDraft.kind.toLowerCase()}.bkv-intent.json`);
    ctx.setStatus('Exported unsigned intent JSON for offline signer.', 'ok');
  };
  $('pqImportFile').onchange = async (e) => {
    const file = e.target.files && e.target.files[0];
    if (!file) return;
    try {
      const text = await file.text();
      const env = parseSignedEnvelopeText(text);
      lastEnvelope = env;
      $('pqSignedIn').value = JSON.stringify(env, null, 2);
      ctx.setStatus(`Loaded SignedEnvelope ${env.operationId.slice(0, 12)}…`, 'ok');
    } catch (err) {
      ctx.setStatus(err.message || 'Invalid signed envelope file.', 'err');
    }
    e.target.value = '';
  };
  $('pqSubmitBtn').onclick = () => submitSignedEnvelope().catch((e) => ctx.setStatus(e.message || 'Submit failed.', 'err'));
  $('pqFinalizeBtn').onclick = () =>
    submitPermissionlessRecovery('finalize').catch((e) => ctx.setStatus(e.message || 'Finalize failed.', 'err'));
  $('pqExpireBtn').onclick = () =>
    submitPermissionlessRecovery('expire').catch((e) => ctx.setStatus(e.message || 'Expire failed.', 'err'));
  $('pqDeployBtn').onclick = () => deployNewVault().catch((e) => ctx.setStatus(e.message || 'Deploy failed.', 'err'));
  $('pqMigPlanBtn').onclick = () => planMigration().catch((e) => ctx.setStatus(e.message || 'Migration plan failed.', 'err'));
  $('pqMigRun').onclick = () => executeNextMigrationStep().catch((e) => ctx.setStatus(e.message || 'Migration step failed.', 'err'));
  $('pqMigReset').onclick = () => {
    if (lastMigPlan && lastMigPlan.ok) {
      clearMigrationJournal(1, lastMigPlan.legacyAa, lastMigPlan.destVault);
      ctx.setStatus('Cleared local migration journal.', 'ok');
      planMigration().catch(() => {});
    }
  };
}

export function onPqTabOpen() {
  if (!ctx) return;
  $('pqBaseWarn').hidden = ctx.getChainId() === 1;
  if (ctx.getChainId() === 1 && $('pqVaultIn').value.trim() && isAddress($('pqVaultIn').value.trim())) {
    inspectVault().catch(() => {});
  }
}
