#!/usr/bin/env node
import { isEntrypoint } from '../entrypoint.mjs';
import { timingSafeEqual } from 'node:crypto';
import { chmodSync, existsSync, mkdirSync, readFileSync, statSync, unlinkSync } from 'node:fs';
import { createServer } from 'node:net';
import { dirname, join } from 'node:path';
import {
  ENTRY_POINT,
  PLACEHOLDER_ECDSA,
  SESSION_KEY_VALIDATOR,
  encodeExecute,
  encodeExecuteBatch,
  encodeGetNonce,
  isAddress,
  kernelEip712Version,
  kernelEnableModes,
  packSudoSignature,
} from '../../onchain-ui/kernel.mjs';
import { CHAINS, alchRpc, normChain } from '../../onchain-ui/chains.mjs';
import { call, chooseRpc, getRpcAlts, getRpcUrl, jrpc, rpcHasDeepLogs, setRpcUrl } from '../../onchain-ui/rpc.mjs';
import { readAccount } from '../../onchain-ui/account.mjs';
import { feesFromBlock, opGas } from '../../onchain-ui/gas.mjs';
import { is7702 } from '../../onchain-ui/dest.mjs';
import { alchKey } from '../../onchain-ui/alchemy.mjs';
import { word } from '../../onchain-ui/util.mjs';
import {
  keystoreLock,
  keystorePath,
  keystoreStatus,
  keystoreUnlock,
  relayerLock,
  relayerStatus,
  relayerUnlock,
  requireUnlockedOwner,
  unlockedOwner,
  withPasswordFile,
} from '../keystore.mjs';
import {
  approveRequest,
  getApproval,
  listApprovals,
  rejectRequest,
} from '../approvals.mjs';
import {
  exportAuditLog,
  readAuditLog,
  recordAuditSafe,
  verifyAuditChain,
} from '../audit.mjs';
import {
  BREAKER_STATES,
  breakerResetDigest,
  checkBreakerGate,
  evaluateAnomalies,
  getBreakerState,
  resetBreaker,
  tripBreaker,
} from '../monitor.mjs';
import {
  encodeDisableSessionExecute,
  encodeInvalidateNonceExecute,
  reconcileSessions,
  sessionCreate,
  sessionDropAllLocal,
  sessionLock,
  sessionRevokeLocal,
  sessionEnableTouches,
  sessionStatus,
  sessionUnlock,
  unlockedSession,
  withUnlockedSession,
} from '../session.mjs';
import {
  attachEnableSignature,
  opJson as signedOpJson,
  purgeAllSignedSessions,
  purgeSignedForSession,
  signUserOp,
  submitUserOp,
} from '../aa-sign.mjs';
import { blacksmithHome, loadPolicy, policyPath, policySigPath, policyStatus } from '../policy.mjs';
import { bumpRevocationEpoch, getRevocationEpoch, listTombstones } from '../tombstone.mjs';
import { buildWysiwysSummary } from '../wysiwys.mjs';
import { abortPlan, createPlan, getPlan, listPlans, runPlan } from '../plan-dag.mjs';
import { isIntegrityError } from '../integrity.mjs';
import {
  listDelegations,
  mintDelegationToken,
  revokeDelegation,
  saveDelegation,
  verifyDelegationChain,
} from '../delegation.mjs';
import { executeFreezeAll } from '../freeze-all.mjs';
import { getGlobalBudgetStatus } from '../global-budget.mjs';
import {
  exportOtlpJson,
  getMetricsSnapshot,
  readTelemetry,
  startSpan,
} from '../telemetry.mjs';
import { generateSafetyAttestation } from '../attestation.mjs';
import { createVsockServer } from './vsock-transport.mjs';

const MAX_LINE_BYTES = 1024 * 1024;
const DAEMON_VERSION = '0.1.0';
const SECRET_KEYS = ['passphrase', 'password', 'private_key', 'mnemonic', 'seed', 'secret', 'keystore_pass'];

function rejectSecrets(params) {
  if (!params || typeof params !== 'object') return;
  for (const k of SECRET_KEYS) {
    if (params[k] !== undefined) {
      throw new Error('Do not pass secrets over signerd IPC. Use mode-0600 passphrase files or OS keychain.');
    }
  }
}

function needAddress(v, label) {
  const a = String(v || '').trim();
  if (!isAddress(a)) throw new Error(`Enter a valid ${label} address (0x + 40 hex).`);
  return a;
}

function needHex(v, label) {
  const s = String(v || '0x').trim();
  if (!/^0x([0-9a-fA-F]{2})*$/.test(s)) throw new Error(`${label} must be 0x-hex.`);
  return s;
}

function numField(v, label) {
  if (v == null || v === '') return 0n;
  if (typeof v === 'number' && !Number.isSafeInteger(v)) {
    throw new Error(`${label} is not an exact integer. Pass a hex string.`);
  }
  try {
    return BigInt(v);
  } catch {
    throw new Error(`${label} must be a number or hex string.`);
  }
}

function normOp(raw) {
  let op = raw;
  if (typeof raw === 'string') {
    try {
      op = JSON.parse(raw);
    } catch {
      throw new Error('userOp string must be JSON.');
    }
  }
  if (!op || typeof op !== 'object' || Array.isArray(op)) throw new Error('userOp must be an object.');
  return {
    sender: needAddress(op.sender, 'sender'),
    nonce: numField(op.nonce, 'nonce'),
    initCode: needHex(op.initCode || '0x', 'initCode'),
    callData: needHex(op.callData, 'callData'),
    callGasLimit: numField(op.callGasLimit, 'callGasLimit'),
    verificationGasLimit: numField(op.verificationGasLimit, 'verificationGasLimit'),
    preVerificationGas: numField(op.preVerificationGas, 'preVerificationGas'),
    maxFeePerGas: numField(op.maxFeePerGas, 'maxFeePerGas'),
    maxPriorityFeePerGas: numField(op.maxPriorityFeePerGas, 'maxPriorityFeePerGas'),
    paymasterAndData: needHex(op.paymasterAndData || '0x', 'paymasterAndData'),
    signature: needHex(op.signature || '0x', 'signature'),
  };
}

function loadToken(tokenFile) {
  const f = String(tokenFile || process.env.BLACKSMITH_SIGNERD_TOKEN_FILE || '').trim();
  if (!f) return '';
  if (!existsSync(f)) throw new Error(`BLACKSMITH_SIGNERD_TOKEN_FILE does not exist: ${f}`);
  if ((statSync(f).mode & 0o077) !== 0) {
    throw new Error('BLACKSMITH_SIGNERD_TOKEN_FILE must be mode 0600.');
  }
  return readFileSync(f, 'utf8').replace(/\n$/, '');
}

function tokenMatches(expected, got) {
  const a = Buffer.from(String(expected || ''), 'utf8');
  const b = Buffer.from(String(got || ''), 'utf8');
  if (a.length !== b.length || a.length === 0) return false;
  return timingSafeEqual(a, b);
}

function makeChainRunner() {
  const sessions = new Map();
  return async function withChain(chain, params, fn) {
    const pasted = typeof (params && params.rpc) === 'string' && params.rpc.trim() ? params.rpc.trim() : '';
    const via = pasted || alchRpc(alchKey((params && params.alchemy) || process.env.ALCHEMY_API_KEY || ''), chain);
    const key = chain + '|' + via;
    let s = sessions.get(key);
    if (!s) {
      try {
        await chooseRpc(chain, via || undefined, CHAINS[chain].rpcs);
      } catch (e) {
        if (via) {
          throw new Error(
            `Custom RPC failed (${e.message || e}). It is the only URL tried — paste another or unset it; there is no public fall-through.`,
          );
        }
        throw e;
      }
      s = { url: getRpcUrl(), alts: getRpcAlts(), deep: rpcHasDeepLogs(), custom: !!via };
      sessions.set(key, s);
    } else {
      setRpcUrl(s.url, s.alts);
    }
    try {
      return await fn(s);
    } catch (e) {
      sessions.delete(key);
      throw e;
    }
  };
}

export async function startSignerd(opts = {}) {
  const socketPath =
    opts.socketPath ||
    String(process.env.BLACKSMITH_SIGNERD_SOCK || '').trim() ||
    join(blacksmithHome(), 'signerd.sock');
  const requireSignedPolicy =
    opts.requireSignedPolicy !== undefined
      ? Boolean(opts.requireSignedPolicy)
      : process.env.BLACKSMITH_SIGNERD_ALLOW_UNSIGNED_POLICY !== '1';
  const expectedOwner = opts.expectedOwner || process.env.BLACKSMITH_POLICY_OWNER || '';
  const requireIntegrityManifest =
    opts.requireIntegrityManifest !== undefined
      ? Boolean(opts.requireIntegrityManifest)
      : process.env.BLACKSMITH_REQUIRE_INTEGRITY_MANIFEST === '1';
  const skipIntegrityCheck =
    opts.skipIntegrityCheck === true || process.env.BLACKSMITH_DEV_UNPINNED === '1';
  const rootDir = opts.rootDir || opts.integrityRootDir || undefined;
  const policyOpts = {
    requireSignedPolicy,
    requireIntegrityManifest,
    skipIntegrityCheck,
    ...(rootDir ? { rootDir } : {}),
    ...(expectedOwner ? { expectedOwner } : {}),
  };

  // Startup supply-chain integrity verification (fails closed if v2 manifest is tampered).
  const startupPolicyFile = policyPath();
  const startupSigFile = policySigPath(startupPolicyFile);
  if (!skipIntegrityCheck && (requireIntegrityManifest || (existsSync(startupPolicyFile) && existsSync(startupSigFile)))) {
    try {
      loadPolicy(policyOpts);
    } catch (e) {
      if (isIntegrityError(e)) {
        const reason = (e && e.message) || String(e);
        recordAuditSafe({
          event: 'INTEGRITY_MISMATCH',
          actor: 'signerd_startup',
          decision: 'TRIPPED',
          result: 'startup_refused',
          details: { reason, mismatches: Array.isArray(e.mismatches) ? e.mismatches : [] },
        });
        try {
          tripBreaker({
            reason,
            rule: 'integrity_mismatch',
            actor: 'signerd_startup',
            details: { mismatches: e.mismatches || [] },
          });
        } catch {
        }
        throw e;
      }
      if (requireIntegrityManifest) throw e;
    }
  }
  const sockMode = opts.sockMode != null ? Number(opts.sockMode) : Number.parseInt(process.env.BLACKSMITH_SIGNERD_SOCK_MODE || '600', 8);
  if (sockMode !== 0o600 && sockMode !== 0o660) {
    throw new Error('signerd socket mode must be 0600 or 0660.');
  }
  const authToken = opts.authToken !== undefined ? String(opts.authToken) : loadToken(opts.tokenFile);
  const vsockSpec = opts.vsock || String(process.env.BLACKSMITH_SIGNERD_VSOCK || '').trim();
  const vAtt = opts.vsockAttestation || {};
  const clientToken = opts.vsockToken;
  const vsockMethods = new Set(['ping', 'attestation.generate']);
  if (vsockSpec) {
    if (typeof clientToken !== 'string' || !clientToken.trim() || tokenMatches(clientToken, authToken)) {
      throw new Error('vsock requires a separate nonempty client token.');
    }
    if (vAtt.requireClientQuote !== true || !/^0x[0-9a-f]{64}$/i.test(vAtt.expectedClientMeasurement) ||
        typeof vAtt.verifyClientQuote !== 'function') {
      throw new Error('vsock requires a pinned client measurement and an identity verifier.');
    }
    if (opts.vsockTransactions === true) {
      vsockMethods.add('userop.sign');
      vsockMethods.add('userop.submit');
    }
  }
  const allowedUids = Array.isArray(opts.allowedUids)
    ? opts.allowedUids.map(Number)
    : process.env.BLACKSMITH_SIGNERD_ALLOWED_UIDS
      ? process.env.BLACKSMITH_SIGNERD_ALLOWED_UIDS.split(',').map((s) => Number(s.trim())).filter(Number.isFinite)
      : null;
  const peerCredCheck = typeof opts.peerCredCheck === 'function' ? opts.peerCredCheck : null;

  mkdirSync(dirname(socketPath), { recursive: true });
  if (dirname(socketPath) === blacksmithHome()) {
    try {
      chmodSync(dirname(socketPath), 0o700);
    } catch {
    }
  }
  if (existsSync(socketPath)) {
    const st = statSync(socketPath);
    if (!st.isSocket()) throw new Error(`Refusing to overwrite non-socket file at ${socketPath}.`);
    unlinkSync(socketPath);
  }

  const withChain = makeChainRunner();
  let serialQ = Promise.resolve();
  const serialize = (fn) => {
    const run = serialQ.catch(() => {}).then(fn);
    serialQ = run.catch(() => {});
    return run;
  };

  async function dispatch(method, params) {
    rejectSecrets(params);
    switch (method) {
      case 'ping':
        return {
          ok: true,
          pid: process.pid,
          uid: typeof process.getuid === 'function' ? process.getuid() : null,
          requireSignedPolicy,
          version: DAEMON_VERSION,
        };

      case 'policy.status':
        return policyStatus(policyOpts);

      case 'integrity.status': {
        const st = policyStatus(policyOpts);
        return {
          sigVersion: st.sigVersion || 0,
          manifestHash: st.manifestHash || '',
          integrityVerified: Boolean(st.integrityVerified),
          integrityFileCount: st.integrityFileCount || 0,
          requireIntegrityManifest: Boolean(st.requireIntegrityManifest),
          valid: st.valid,
          error: st.error || '',
        };
      }

      case 'delegation.mint':
        return serialize(async () => {
          const pol = loadPolicy(policyOpts);
          if (pol.missing) throw new Error('policy: policy.json is required before minting a delegation.');
          const delegate = needAddress(params && params.delegate, 'delegate');
          const caveats = (params && params.caveats) || {};
          const nowMs = params && params.now != null ? Number(params.now) : Date.now();
          const nowSec = Math.floor(nowMs / 1000);
          const ttl = params && params.ttl_seconds != null ? Number(params.ttl_seconds) : 3600;
          const validAfter = params && params.valid_after != null ? Number(params.valid_after) : nowSec;
          const validUntil = params && params.valid_until != null ? Number(params.valid_until) : validAfter + ttl;
          const maxDepth = params && params.max_depth != null ? Number(params.max_depth) : 0;
          const account = params && params.account ? needAddress(params.account, 'account') : '';
          const chainId = params && params.chain_id != null ? Number(params.chain_id) : null;
          const epoch = getRevocationEpoch({ account });
          const ns = params && params.namespace;

          let token;
          const parentRef = (params && (params.parent_chain || params.parent_token || params.parent_id)) || null;
          if (parentRef) {
            const parentRes = verifyDelegationChain(parentRef, {
              policy: pol,
              expectedOwner: expectedOwner || pol.policySigner || '',
              now: nowMs,
              account,
              chainId,
            });
            const sess = unlockedSession(ns);
            if (!sess) throw new Error('Unlock the parent session key before minting a sub-delegation.');
            if (String(sess.address).toLowerCase() !== String(parentRes.leaf.delegate).toLowerCase()) {
              throw new Error(
                `DELEGATION_CHAIN_BROKEN: unlocked session ${sess.address} does not match parent delegate ${parentRes.leaf.delegate}.`,
              );
            }
            token = withUnlockedSession(
              (file, pw) =>
                mintDelegationToken({
                  issuer: sess.address,
                  delegate,
                  caveats,
                  validAfter,
                  validUntil,
                  maxDepth,
                  parentToken: parentRes.leaf,
                  parentPolicy: parentRes.effectivePolicy,
                  account,
                  chainId,
                  epoch: Math.max(epoch, Number(sess.epoch || 0)),
                  keystoreFile: file,
                  passwordFile: pw,
                  now: nowMs,
                }),
              ns,
            );
          } else {
            requireUnlockedOwner();
            const owner = unlockedOwner();
            token = withPasswordFile((pw) =>
              mintDelegationToken({
                issuer: owner.address,
                delegate,
                caveats,
                validAfter,
                validUntil,
                maxDepth,
                rootPolicyHash: pol.policyHash,
                parentPolicy: pol,
                account,
                chainId,
                epoch,
                keystoreFile: keystorePath(),
                passwordFile: pw,
                now: nowMs,
              }),
            );
          }
          saveDelegation(token);
          recordAuditSafe({
            event: 'DELEGATION_MINTED',
            account: token.account || '',
            chain_id: token.chain_id,
            policy_hash: pol.policyHash || '',
            actor: token.issuer,
            namespace: ns || '',
            decision: 'ALLOW',
            result: 'minted',
            details: {
              delegation_id: token.id,
              token_hash: token.token_hash,
              delegate: token.delegate,
              depth: token.depth,
              max_depth: token.max_depth,
              valid_until: token.valid_until,
            },
          });
          return token;
        });

      case 'delegation.verify': {
        const pol = loadPolicy(policyOpts);
        const ref = params && (params.chain || params.delegation || params.id || params.token_hash);
        const res = verifyDelegationChain(ref, {
          policy: pol,
          expectedOwner: expectedOwner || pol.policySigner || '',
          now: params && params.now != null ? Number(params.now) : Date.now(),
          account: (params && params.account) || '',
          chainId: params && params.chain_id != null ? Number(params.chain_id) : null,
        });
        return {
          ok: true,
          depth: res.depth,
          leaf: res.leaf,
          delegates: res.delegates,
          tokenHashes: res.tokenHashes,
        };
      }

      case 'delegation.list':
        return listDelegations({
          delegate: (params && params.delegate) || '',
          issuer: (params && params.issuer) || '',
          includeRevoked: !(params && params.includeRevoked === false),
        });

      case 'delegation.revoke':
        return serialize(async () => {
          const ref = params && (params.id || params.token_hash || params.delegation);
          if (!ref) throw new Error('delegation.revoke requires id or token_hash.');
          return revokeDelegation(ref, {
            reason: (params && params.reason) || 'manual_revoke',
            actor: (params && params.actor) || 'operator',
          });
        });

      case 'keystore.status':
        return {
          owner: keystoreStatus(),
          relayer: relayerStatus(),
          policy: policyStatus(policyOpts),
        };

      case 'keystore.unlock':
        return serialize(async () => {
          const role = String((params && params.role) || 'owner').toLowerCase();
          if (role === 'relayer') {
            const address = relayerUnlock();
            return { role: 'relayer', address };
          }
          if (role !== 'owner') throw new Error('keystore role must be owner or relayer.');
          const address = keystoreUnlock();
          try {
            sessionUnlock();
          } catch {
          }
          return { role: 'owner', address };
        });

      case 'keystore.lock':
        return serialize(async () => {
          const role = String((params && params.role) || 'all').toLowerCase();
          if (role === 'relayer') {
            relayerLock();
            return { role: 'relayer', locked: true };
          }
          if (role === 'owner') {
            keystoreLock();
            sessionLock();
            return { role: 'owner', locked: true };
          }
          keystoreLock();
          relayerLock();
          sessionLock();
          return { role: 'all', locked: true };
        });

      case 'session.status':
        return sessionStatus(params && params.namespace);

      case 'session.create':
        return serialize(async () =>
          sessionCreate({
            targets: params && params.targets,
            selectors: params && params.selectors,
            permissions: params && params.permissions,
            fromPolicy: params && params.from_policy === true,
            valueLimit: params && params.value_limit,
            validUntil: params && params.valid_until,
            ttlSeconds: params && params.ttl_seconds,
            perpetual: params && params.perpetual === true,
            unrestricted: params && params.unrestricted,
            namespace: params && params.namespace,
            policyOpts,
          }),
        );

      case 'session.unlock':
        return serialize(async () => ({
          address: sessionUnlock(params && params.session, params && params.namespace),
        }));

      case 'session.lock':
        return serialize(async () => {
          sessionLock(params && params.namespace);
          return { locked: true };
        });

      case 'session.revoke':
        return serialize(async () => {
          const sk = needAddress(params && params.session, 'session');
          sessionRevokeLocal(sk, params && params.namespace, {
            account: (params && params.account) || '',
            reason: (params && params.reason) || 'manual_revoke',
            actor: (params && params.actor) || 'operator',
            txHash: (params && params.txHash) || '',
          });
          const purgedSignedOps = purgeSignedForSession(sk);
          return { revoked: sk, tombstoned: true, purgedSignedOps };
        });

      case 'session.tombstones':
        return listTombstones();

      case 'session.bump_epoch':
        return serialize(async () => {
          const account = params && params.account ? needAddress(params.account, 'account') : '';
          const rec = bumpRevocationEpoch({
            account,
            namespace: params && params.namespace,
            reason: (params && params.reason) || 'manual_epoch_bump',
            actor: (params && params.actor) || 'operator',
            txHash: (params && params.txHash) || '',
          });
          sessionLock('*');
          const purgedSignedOps = purgeAllSignedSessions();
          return {
            epoch: rec.epoch,
            account: rec.account,
            purgedSignedOps,
            ...(params && params.invalidateNonce != null
              ? { invalidateNonceCallData: encodeInvalidateNonceExecute(params.invalidateNonce) }
              : {}),
          };
        });

      case 'session.reconcile':
        return serialize(async () => {
          const chain = normChain(params && params.chain);
          return withChain(chain, params, async () => {
            let aa = params && params.account ? needAddress(params.account, 'account') : '';
            if (!aa) {
              const eoa = needAddress(params && params.eoa, 'owner EOA');
              const r = await readAccount(eoa);
              if (!r.picked.aa) throw new Error('No Kernel account found for this owner EOA on this chain.');
              aa = r.picked.aa;
            }
            return reconcileSessions({
              account: aa,
              chainId: chain,
              namespace: params?.namespace,
              extraKeys: Array.isArray(params && params.extra_sessions) ? params.extra_sessions : [],
            });
          });
        });

      case 'session.enable':
        return serialize(async () => {
          const chain = normChain(params && params.chain);
          return withChain(chain, params, async () => {
            const eoa = needAddress(params && params.eoa, 'owner EOA');
            const r = await readAccount(eoa);
            if (!r.picked.deployed) throw new Error('Kernel must be live before enabling a session key.');
            const modes = kernelEnableModes(r.impl);
            const version = kernelEip712Version(r.impl);
            if (!modes.length || !version) {
              throw new Error('This Kernel implementation cannot enable a session key. Owner sudo can still send.');
            }
            sessionUnlock(params && params.session, params?.namespace);
            const session = unlockedSession(params?.namespace);
            const nonceRaw = String(
              await call(SESSION_KEY_VALIDATOR, '0x7ecebe00' + String(r.picked.aa).replace(/^0x/i, '').toLowerCase().padStart(64, '0')),
            ).replace(/^0x/i, '');
            const lastNonce = BigInt('0x' + nonceRaw.padStart(128, '0').slice(0, 64));
            const sessNonce = lastNonce + 1n;
            const fees = feesFromBlock(await jrpc(getRpcUrl(), 'eth_getBlockByNumber', ['latest', false]));
            const gas = { ...opGas(1), verificationGasLimit: 1000000n };
            const nonceHex = await call(ENTRY_POINT, encodeGetNonce(r.picked.aa));
            const epNonce = word(nonceHex);
            const base = {
              sender: r.picked.aa,
              initCode: '0x',
              ...gas,
              ...fees,
              paymasterAndData: '0x',
              signature: packSudoSignature(PLACEHOLDER_ECDSA),
            };
            const parts = [
              `${modes.length === 1 ? 'One enable UserOp is' : 'Enable UserOps are'} signed and held in signerd. Submit them in this order. The signatures are not in this reply.`,
              modes.length > 1
                ? 'Submit the execute hash and wait until it is in a block. The executeBatch hash uses the next session nonce, so a dry-run before that reverts with invalid nonce.'
                : '',
              `Domain version ${version}.`,
              'Each enable call is the bare selector, so the target can revert it and the UserOperationEvent can show success false. The session is installed during validation either way.',
              '',
            ];
            const touches = sessionEnableTouches(session);
            if (!touches.length) {
              throw new Error('Enable needs a target and a 4-byte selector. That call is the UserOp the enable runs.');
            }
            let delegatedTarget = false;
            for (const touch of touches) {
              const code = await jrpc(getRpcUrl(), 'eth_getCode', [touch.to, 'latest']);
              if (is7702(code)) delegatedTarget = true;
            }
            if (delegatedTarget) {
              parts.push('A permission target delegates to another contract. The enable call runs that code, the same as a later session call.', '');
            }
            const ops = [];
            let n = 0;
            for (const mode of modes) {
              const legs = mode === 'execute' ? touches.slice(0, 1) : touches;
              const op = {
                ...base,
                nonce: epNonce + BigInt(n),
                callData:
                  mode === 'execute'
                    ? encodeExecute(legs[0].to, 0n, legs[0].data)
                    : encodeExecuteBatch(legs.map((leg) => ({ to: leg.to, value: 0n, data: leg.data }))),
              };
              const signed = await attachEnableSignature(op, chain, r.picked.aa, session, sessNonce + BigInt(n), version, { policyOpts, namespace: params?.namespace });
              const opText = signedOpJson(signed.op);
              parts.push(mode, opText, `userOpHash ${signed.userOpHash}`, '');
              ops.push({ mode, opJson: opText, userOpHash: signed.userOpHash });
              n += 1;
            }
            return { text: parts.join('\n'), ops };
          });
        });

      case 'userop.sign':
        return serialize(async () => {
          const op = normOp(params && params.userOp);
          const chain = normChain(params && params.chain);
          const preGate = checkBreakerGate({
            stage: 'signerd_sign',
            actor: (params && params.signer) || 'auto',
            account: op.sender,
            chainId: chain,
          });
          if (!preGate.allowed) throw new Error(preGate.error);
          return withChain(chain, params, async () => {
            const signed = await signUserOp(op, {
              signer: params && params.signer,
              chainId: chain,
              intent: params && params.intent,
              expectedSummaryHash:
                (params && (params.expectedSummaryHash || params.summaryHash || params.summary_hash)) || '',
              planGraph: (params && params.planGraph) || null,
              delegation: (params && (params.delegationChain || params.delegation)) || null,
              namespace: params && params.namespace,
              policyOpts,
            });
            if (signed.status === 'pending_approval') {
              return {
                status: 'pending_approval',
                approval_id: signed.approval_id,
                userOpHash: signed.userOpHash,
                expires_at: signed.expires_at,
                triggers: signed.triggers || [],
                reason: signed.reason || '',
                intentHash: signed.intentHash || '',
                stateDiffHash: signed.stateDiffHash || '',
                summaryHash: signed.summaryHash || '',
                wysiwysSummary: signed.wysiwysSummary || '',
              };
            }
            return {
              status: 'signed',
              signer: signed.signer,
              session: signed.session || '',
              owner: signed.owner || '',
              userOpHash: signed.userOpHash,
              intentHash: signed.intentHash || '',
              stateDiffHash: signed.stateDiffHash || '',
              summaryHash: signed.summaryHash || '',
              ...(signed.approval_id ? { approval_id: signed.approval_id } : {}),
              opJson: signedOpJson(signed.op),
            };
          });
        });

      case 'userop.submit':
        return serialize(async () => {
          const op = normOp(params && params.userOp);
          const chain = normChain(params && params.chain);
          const preGate = checkBreakerGate({
            stage: params && params.live === true ? 'signerd_submit_live' : 'signerd_submit_dry_run',
            actor: (params && params.gasPayer) || 'auto',
            account: op.sender,
            chainId: chain,
          });
          if (!preGate.allowed) throw new Error(preGate.error);
          return withChain(chain, params, async (s) => {
            return submitUserOp(op, {
              live: params && params.live === true,
              dry_run: params && params.dry_run,
              chain,
              eoa: params && params.eoa,
              gasPayer: params && params.gasPayer,
              intent: params && params.intent,
              expectedSummaryHash:
                (params && (params.expectedSummaryHash || params.summaryHash || params.summary_hash)) || '',
              planGraph: (params && params.planGraph) || null,
              delegation: (params && (params.delegationChain || params.delegation)) || null,
              namespace: params && params.namespace,
              exclusiveRpc: s.custom,
              policyOpts,
            });
          });
        });

      case 'wysiwys.summarize': {
        const op = normOp(params && params.userOp);
        const chain = params && params.chain != null ? normChain(params.chain) : null;
        return buildWysiwysSummary({
          userOp: op,
          chainId: chain,
          simulationDiff: (params && params.simulationDiff) || null,
          planGraph: (params && params.planGraph) || null,
        });
      }

      case 'plan.create':
        return serialize(async () =>
          createPlan((params && params.plan) || params, {
            namespace: params && params.namespace,
            policyOpts,
          }),
        );

      case 'plan.get': {
        const pid = params && (params.plan_id || params.id);
        if (!pid) throw new Error('plan.get requires plan_id.');
        const rec = getPlan(pid);
        if (!rec) throw new Error(`Plan ${pid} not found.`);
        return rec;
      }

      case 'plan.list':
        return listPlans({ status: params && params.status });

      case 'plan.abort':
        return serialize(async () => {
          const pid = params && (params.plan_id || params.id);
          if (!pid) throw new Error('plan.abort requires plan_id.');
          return abortPlan(pid, {
            reason: (params && params.reason) || 'Manually aborted',
            actor: (params && params.actor) || 'operator',
          });
        });

      case 'plan.run':
        return serialize(async () => {
          const pid = params && (params.plan_id || params.id);
          if (!pid) throw new Error('plan.run requires plan_id.');
          const snap = getPlan(pid);
          if (!snap) throw new Error(`Plan ${pid} not found.`);
          const chain = normChain((params && params.chain) ?? snap.chain_id);
          const preGate = checkBreakerGate({
            stage: params && params.live === true ? 'signerd_plan_live' : 'signerd_plan_dry_run',
            actor: (params && params.signer) || 'auto',
            account: snap.sender,
            chainId: chain,
          });
          if (!preGate.allowed) throw new Error(preGate.error);
          return withChain(chain, params, async (s) =>
            runPlan(pid, {
              live: params && params.live === true,
              signer: params && params.signer,
              gasPayer: params && params.gasPayer,
              eoa: params && params.eoa,
              exclusiveRpc: s.custom,
              namespace: params && params.namespace,
              policyOpts,
            }),
          );
        });

      case 'approvals.list':
        return listApprovals({ status: params && params.status });

      case 'approvals.get': {
        const id = params && (params.id || params.approval_id || params.userOpHash);
        if (!id) throw new Error('approvals.get requires id, approval_id, or userOpHash.');
        const rec = getApproval(id);
        if (!rec) throw new Error(`Approval ${id} not found.`);
        return rec;
      }

      case 'approvals.approve':
        return serialize(async () => {
          const id = params && (params.id || params.approval_id || params.userOpHash);
          if (!id) throw new Error('approvals.approve requires id, approval_id, or userOpHash.');
          const note = (params && params.note) || '';
          const expectedSummaryHash =
            (params && (params.expectedSummaryHash || params.summaryHash || params.summary_hash)) || '';
          if (params && params.useOwnerKeystore === true) {
            requireUnlockedOwner();
            return withPasswordFile((pw) =>
              approveRequest(id, {
                keystoreFile: keystorePath(),
                passwordFile: pw,
                expectedOwner,
                expectedSummaryHash,
                note,
              }),
            );
          }
          if (opts.cosigner && !(params && params.signature)) {
            return approveRequest(id, {
              approver: (params && params.approver) || '',
              expectedOwner,
              expectedSummaryHash,
              cosigner: opts.cosigner,
              note,
            });
          }
          return approveRequest(id, {
            approver: (params && params.approver) || '',
            expectedOwner,
            expectedSummaryHash,
            signature: (params && params.signature) || '',
            note,
          });
        });

      case 'approvals.reject':
        return serialize(async () => {
          const id = params && (params.id || params.approval_id || params.userOpHash);
          if (!id) throw new Error('approvals.reject requires id, approval_id, or userOpHash.');
          return rejectRequest(id, {
            approver: (params && params.approver) || 'operator',
            note: (params && params.note) || '',
          });
        });

      case 'audit.list':
        return readAuditLog({
          event: params && params.event,
          userOpHash: params && params.userOpHash,
          approvalId: params && params.approvalId,
          namespace: params && params.namespace,
          sinceTs: params && params.sinceTs,
          untilTs: params && params.untilTs,
          limit: params && params.limit,
        });

      case 'audit.verify':
        return verifyAuditChain();

      case 'audit.export':
        return {
          format: String((params && params.format) || 'json').toLowerCase(),
          data: exportAuditLog({
            format: (params && params.format) || 'json',
            event: params && params.event,
            userOpHash: params && params.userOpHash,
            approvalId: params && params.approvalId,
            namespace: params && params.namespace,
            sinceTs: params && params.sinceTs,
            untilTs: params && params.untilTs,
            limit: params && params.limit,
          }),
        };

      case 'breaker.status': {
        const doc = getBreakerState();
        return {
          ...doc,
          ...(doc.state !== BREAKER_STATES.ARMED ? { reset_digest: breakerResetDigest(doc) } : {}),
        };
      }

      case 'breaker.trip':
        return serialize(async () => {
          let pol = null;
          try {
            pol = loadPolicy(policyOpts);
          } catch {
          }
          const doc = tripBreaker({
            reason: (params && params.reason) || 'Manual circuit breaker trip',
            rule: (params && params.rule) || 'manual_trip',
            actor: (params && params.actor) || 'operator',
            details: (params && params.details) || {},
            policy: pol,
          });
          keystoreLock();
          relayerLock();
          sessionLock();
          return doc;
        });

      case 'breaker.evaluate':
        return serialize(async () => {
          let pol = null;
          try {
            pol = loadPolicy(policyOpts);
          } catch {
          }
          const res = evaluateAnomalies({ policy: pol });
          if (res.state === BREAKER_STATES.TRIPPED) {
            keystoreLock();
            relayerLock();
            sessionLock();
          }
          return res;
        });

      case 'breaker.reset':
        return serialize(async () => {
          let pol = null;
          try {
            pol = loadPolicy(policyOpts);
          } catch {
          }
          const note = (params && params.note) || '';
          if (params && params.useOwnerKeystore === true) {
            requireUnlockedOwner();
            return withPasswordFile((pw) =>
              resetBreaker({
                keystoreFile: keystorePath(),
                passwordFile: pw,
                expectedOwner,
                note,
                policy: pol,
              }),
            );
          }
          if (opts.cosigner && !(params && params.signature)) {
            return resetBreaker({
              approver: (params && params.approver) || '',
              expectedOwner,
              cosigner: opts.cosigner,
              note,
              policy: pol,
            });
          }
          return resetBreaker({
            approver: (params && params.approver) || '',
            expectedOwner,
            signature: (params && params.signature) || '',
            note,
            policy: pol,
          });
        });

      case 'freeze.all':
        return serialize(async () =>
          executeFreezeAll({
            reason: (params && params.reason) || 'Cross-chain Freeze-All kill switch triggered',
            actor: (params && params.actor) || 'operator',
            account: (params && params.account) || '',
            chains: params && params.chains,
            extraSessions: (params && params.extraSessions) || [],
            validator: (params && params.validator) || '',
            validators: (params && params.validators) || null,
            spendHook: (params && params.spendHook) || '',
            spendHooks: (params && params.spendHooks) || null,
            invalidateNonce: params && params.invalidateNonce != null ? BigInt(params.invalidateNonce) : 1n,
            keepSessions: Boolean(params && params.keepSessions),
          }),
        );

      case 'budget.status': {
        let pol = null;
        try {
          pol = loadPolicy(policyOpts);
        } catch {
        }
        return getGlobalBudgetStatus({
          policy: pol,
          now: params && params.now != null ? Number(params.now) : Date.now(),
        });
      }

      case 'telemetry.metrics':
        return getMetricsSnapshot({ reset: Boolean(params && params.reset) });

      case 'telemetry.list':
        return readTelemetry({
          name: (params && params.name) || '',
          recordType: (params && params.recordType) || '',
          sinceMs: params && params.sinceMs != null ? Number(params.sinceMs) : null,
          untilMs: params && params.untilMs != null ? Number(params.untilMs) : null,
          limit: params && params.limit != null ? Number(params.limit) : 200,
        });

      case 'telemetry.export':
        return exportOtlpJson({
          sinceMs: params && params.sinceMs != null ? Number(params.sinceMs) : null,
          limit: params && params.limit != null ? Number(params.limit) : 500,
        });

      case 'attestation.generate':
        return generateSafetyAttestation({
          homeDir: blacksmithHome(),
          rootDir,
          expectedOwner,
          includeFileHashes: !(params && params.includeFileHashes === false),
        });

      case 'panic':
        return serialize(async () => {
          let pol = null;
          try {
            pol = loadPolicy(policyOpts);
          } catch {
          }
          const reason = (params && params.reason) || 'Emergency panic kill switch triggered';
          const breaker = tripBreaker({
            reason,
            rule: 'manual_panic',
            actor: (params && params.actor) || 'operator',
            policy: pol,
          });
          keystoreLock();
          relayerLock();
          sessionLock('*');
          const purgedSignedOps = purgeAllSignedSessions();
          const droppedSessions =
            params && params.keepSessions === true
              ? []
              : sessionDropAllLocal(undefined, {
                  bumpEpoch: true,
                  reason,
                  actor: (params && params.actor) || 'operator',
                });
          const revocationEpoch = getRevocationEpoch();
          const disableDrafts = droppedSessions.map((sk) => ({
            session: sk,
            callData: encodeDisableSessionExecute(sk),
          }));
          recordAuditSafe({
            event: 'PANIC',
            actor: (params && params.actor) || 'operator',
            decision: 'TRIPPED',
            result: 'panic_executed',
            details: {
              reason,
              dropped_sessions_count: droppedSessions.length,
              dropped_sessions: droppedSessions,
              purged_signed_ops: purgedSignedOps,
              revocation_epoch: revocationEpoch,
            },
          });
          return {
            breaker,
            locked: { owner: true, relayer: true, session: true },
            droppedSessions,
            purgedSignedOps,
            revocationEpoch,
            disableDrafts,
          };
        });

      default: {
        const err = new Error(`Method not found: ${method}`);
        err.code = -32601;
        throw err;
      }
    }
  }

  const sockets = new Set();
  const server = createServer((socket) => {
    sockets.add(socket);
    socket.on('close', () => sockets.delete(socket));

    if (peerCredCheck) {
      let cred;
      try {
        cred = peerCredCheck(socket);
      } catch (e) {
        socket.end(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32001, message: (e && e.message) || 'Peer credential check failed.' } }) + '\n');
        return;
      }
      if (cred === false || (allowedUids && cred && typeof cred.uid === 'number' && !allowedUids.includes(cred.uid))) {
        socket.end(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32001, message: 'Unauthorized peer UID.' } }) + '\n');
        return;
      }
    } else if (allowedUids && typeof process.getuid === 'function' && sockMode === 0o600 && !allowedUids.includes(process.getuid())) {
      socket.end(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32001, message: 'Unauthorized peer UID.' } }) + '\n');
      return;
    }

    let buf = '';
    socket.setEncoding('utf8');
    socket.on('data', (chunk) => {
      buf += chunk;
      if (buf.length > MAX_LINE_BYTES) {
        socket.end(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Frame exceeds max size.' } }) + '\n');
        socket.destroy();
        return;
      }
      for (;;) {
        const nl = buf.indexOf('\n');
        if (nl < 0) break;
        const line = buf.slice(0, nl).trim();
        buf = buf.slice(nl + 1);
        if (!line) continue;
        let msg;
        try {
          msg = JSON.parse(line);
        } catch {
          socket.write(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } }) + '\n');
          continue;
        }
        const id = msg && msg.id !== undefined ? msg.id : null;
        if (!msg || typeof msg !== 'object' || typeof msg.method !== 'string') {
          socket.write(JSON.stringify({ jsonrpc: '2.0', id, error: { code: -32600, message: 'Invalid Request' } }) + '\n');
          continue;
        }
        if (authToken && !tokenMatches(authToken, msg.auth)) {
          socket.write(JSON.stringify({ jsonrpc: '2.0', id, error: { code: -32001, message: 'Unauthorized signerd client token.' } }) + '\n');
          continue;
        }
        const reqSpan = startSpan('signerd.dispatch', {
          kind: 'SERVER',
          attributes: { method: msg.method },
        });
        dispatch(msg.method, msg.params || {})
          .then((result) => {
            reqSpan.end({ status: 'OK' });
            if (!socket.destroyed) socket.write(JSON.stringify({ jsonrpc: '2.0', id, result }) + '\n');
          })
          .catch((e) => {
            reqSpan.end({ status: 'ERROR', message: (e && e.message) || 'signerd error' });
            const code = e && typeof e.code === 'number' ? e.code : -32000;
            if (!socket.destroyed) {
              socket.write(JSON.stringify({ jsonrpc: '2.0', id, error: { code, message: (e && e.message) || 'signerd error' } }) + '\n');
            }
          });
      }
    });
  });

  await new Promise((resolveListen, rejectListen) => {
    server.once('error', rejectListen);
    server.listen(socketPath, () => {
      server.removeListener('error', rejectListen);
      resolveListen();
    });
  });
  chmodSync(socketPath, sockMode);

  let vsockServer = null;
  if (vsockSpec) {
    vsockServer = await createVsockServer({
      vsock: vsockSpec,
      bridgeHost: opts.vsockBridgeHost || '127.0.0.1',
      bridgePort: opts.vsockBridgePort != null ? opts.vsockBridgePort : null,
      serverFactory: opts.vsockServerFactory || null,
      teeType: vAtt.teeType || 'nitro',
      measurement: vAtt.measurement || '0x' + '11'.repeat(32),
      requireClientQuote: true,
      expectedClientMeasurement: vAtt.expectedClientMeasurement || '',
      verifyClientQuote: vAtt.verifyClientQuote,
      buildServerQuote: vAtt.buildServerQuote || null,
      onRpc: async (msg) => {
        const id = msg && msg.id !== undefined ? msg.id : null;
        if (!msg || typeof msg !== 'object' || typeof msg.method !== 'string') {
          return { jsonrpc: '2.0', id, error: { code: -32600, message: 'Invalid Request' } };
        }
        if (typeof msg.auth !== 'string' || !tokenMatches(clientToken, msg.auth)) {
          return { jsonrpc: '2.0', id, error: { code: -32001, message: 'Unauthorized signerd client token.' } };
        }
        if (!vsockMethods.has(msg.method)) {
          return { jsonrpc: '2.0', id, error: { code: -32003, message: 'Method unavailable to vsock clients.' } };
        }
        const reqSpan = startSpan('signerd.dispatch', {
          kind: 'SERVER',
          attributes: { method: msg.method, transport: 'vsock' },
        });
        try {
          const result = await dispatch(msg.method, msg.params || {});
          reqSpan.end({ status: 'OK' });
          return { jsonrpc: '2.0', id, result };
        } catch (e) {
          reqSpan.end({ status: 'ERROR', message: (e && e.message) || 'signerd error' });
          const code = e && typeof e.code === 'number' ? e.code : -32000;
          return { jsonrpc: '2.0', id, error: { code, message: (e && e.message) || 'signerd error' } };
        }
      },
    }).catch(error => {
      for (const socket of sockets) socket.destroy();
      server.close();
      throw error;
    });
  }

  let closed = false;
  const close = () =>
    new Promise((resolveClose) => {
      if (closed) {
        resolveClose();
        return;
      }
      closed = true;
      keystoreLock();
      relayerLock();
      sessionLock();
      for (const s of sockets) {
        try {
          s.destroy();
        } catch {
        }
      }
      const finishUnix = () =>
        server.close(() => {
          try {
            if (existsSync(socketPath)) unlinkSync(socketPath);
          } catch {
          }
          resolveClose();
        });
      if (vsockServer) {
        vsockServer.close().finally(finishUnix);
      } else {
        finishUnix();
      }
    });

  return { socketPath, sockMode, requireSignedPolicy, server, vsock: vsockServer, close };
}

function parseCliArgs(argv) {
  const opts = {};
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--socket' && argv[i + 1]) opts.socketPath = argv[++i];
    else if (arg === '--vsock' && argv[i + 1]) opts.vsock = argv[++i];
    else if (arg === '--vsock-bridge-port' && argv[i + 1]) opts.vsockBridgePort = Number(argv[++i]);
    else if (arg === '--owner' && argv[i + 1]) opts.expectedOwner = argv[++i];
    else if (arg === '--token-file' && argv[i + 1]) opts.tokenFile = argv[++i];
    else if (arg === '--sock-mode' && argv[i + 1]) opts.sockMode = Number.parseInt(argv[++i], 8);
    else if (arg === '--allow-uid' && argv[i + 1]) {
      opts.allowedUids = opts.allowedUids || [];
      opts.allowedUids.push(Number(argv[++i]));
    } else if (arg === '--allow-unsigned-policy') opts.requireSignedPolicy = false;
    else if (arg === '--require-integrity') opts.requireIntegrityManifest = true;
    else if (arg === '--dev-unpinned') opts.skipIntegrityCheck = true;
    else if (arg === '--root-dir' && argv[i + 1]) opts.rootDir = argv[++i];
  }
  return opts;
}

if (isEntrypoint(import.meta)) {
  const opts = parseCliArgs(process.argv.slice(2));
  startSignerd(opts)
    .then((daemon) => {
      process.stderr.write(
        JSON.stringify({
          event: 'signerd_listening',
          socket: daemon.socketPath,
          mode: '0' + daemon.sockMode.toString(8),
          requireSignedPolicy: daemon.requireSignedPolicy,
          pid: process.pid,
        }) + '\n',
      );
      const stop = () => {
        daemon.close().finally(() => process.exit(0));
      };
      process.on('SIGINT', stop);
      process.on('SIGTERM', stop);
    })
    .catch((e) => {
      process.stderr.write(`signerd failed to start: ${(e && e.message) || e}\n`);
      process.exit(1);
    });
}
