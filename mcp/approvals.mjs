/**
 * Durable Human-in-the-Loop (HITL) approval queue bound to userOpHash.
 * Uses atomic POSIX file locks matching spend-ledger.mjs and records every
 * state transition to audit.jsonl. Zero npm dependencies.
 */
import { createHash } from 'node:crypto';
import {
  chmodSync,
  closeSync,
  existsSync,
  mkdirSync,
  openSync,
  readdirSync,
  readFileSync,
  statSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import { dirname, join } from 'node:path';
import { isAddress } from '../onchain-ui/kernel.mjs';
import { keccak256 } from './eth-crypto.mjs';
import { castKeyAddress, castSign, castVerify } from './cast-sign.mjs';
import { blacksmithHome, canonicalJson, resolvePolicyOwner } from './policy.mjs';
import { decodeCallData, decodeKnownInnerCall } from './tools-decode.mjs';
import { recordAuditSafe } from './audit.mjs';
import { buildWysiwysSummary, summaryHashesEqual, verifyWysiwysSummary } from './wysiwys.mjs';

const APPROVAL_ID_DOMAIN = 'blacksmith-approval-id-v1\n';
const APPROVAL_DIGEST_DOMAIN = 'blacksmith-approval-v1\n';
const DEFAULT_APPROVAL_TTL_SECONDS = 900;
const LOCK_TIMEOUT_MS = 5000;
const STALE_LOCK_MS = 30_000;
const WAIT_BUF = new Int32Array(new SharedArrayBuffer(4));

function sleepSync(ms) {
  Atomics.wait(WAIT_BUF, 0, 0, ms);
}

export function approvalsDir(homeDir = blacksmithHome()) {
  return join(homeDir, 'approvals');
}

function approvalsLockPath(homeDir = blacksmithHome()) {
  return join(homeDir, 'approvals.lock');
}

export function withApprovalsLock(homeDir, fn) {
  mkdirSync(homeDir, { recursive: true });
  const lockPath = approvalsLockPath(homeDir);
  const deadline = Date.now() + LOCK_TIMEOUT_MS;
  let fd = null;
  let delay = 5;

  while (fd === null) {
    try {
      fd = openSync(lockPath, 'wx', 0o600);
      writeFileSync(fd, JSON.stringify({ pid: process.pid, ts: Date.now() }) + '\n');
      closeSync(fd);
      break;
    } catch (e) {
      if (!e || e.code !== 'EEXIST') throw e;
      try {
        const st = statSync(lockPath);
        if (Date.now() - st.mtimeMs > STALE_LOCK_MS) {
          try {
            unlinkSync(lockPath);
          } catch {
          }
          continue;
        }
      } catch {
        continue;
      }
      if (Date.now() >= deadline) {
        throw new Error(`approvals lock timed out after ${LOCK_TIMEOUT_MS}ms (${lockPath}).`);
      }
      sleepSync(delay);
      delay = Math.min(delay * 2, 40);
    }
  }

  try {
    return fn();
  } finally {
    try {
      unlinkSync(lockPath);
    } catch {
    }
  }
}

export function approvalIdForHash(userOpHash) {
  const h = String(userOpHash || '').trim().toLowerCase();
  if (!/^0x[0-9a-f]{64}$/.test(h)) {
    throw new Error('approval: userOpHash must be a 32-byte 0x-hex string.');
  }
  return 'apr_' + createHash('sha256').update(APPROVAL_ID_DOMAIN + h, 'utf8').digest('hex').slice(0, 16);
}

export function approvalRecordPath(approvalId, homeDir = blacksmithHome()) {
  const id = String(approvalId || '').trim();
  if (!/^apr_[0-9a-f]{16}$/.test(id)) {
    throw new Error(`approval: invalid approval_id "${approvalId}".`);
  }
  return join(approvalsDir(homeDir), `${id}.json`);
}

function resolveId(idOrHash) {
  const s = String(idOrHash || '').trim().toLowerCase();
  if (/^0x[0-9a-f]{64}$/.test(s)) return approvalIdForHash(s);
  if (/^apr_[0-9a-f]{16}$/.test(s)) return s;
  throw new Error(`approval: expected approval_id (apr_...) or 32-byte userOpHash, got "${idOrHash}".`);
}

export function approvalDigest(record) {
  return keccak256(
    Buffer.from(
      APPROVAL_DIGEST_DOMAIN +
        canonicalJson({
          approval_id: record.approval_id,
          user_op_hash: record.user_op_hash,
          chain_id: record.chain_id,
          sender: record.sender,
          expires_at: record.expires_at,
          policy_hash: record.policy_hash || '',
          wysiwys_summary_hash: record.wysiwys_summary_hash || '',
        }),
      'utf8',
    ),
  );
}

/**
 * Verify that an approval record has not been tampered with on disk and that its
 * bound WYSIWYS summaryHash matches the expected hash and/or recomputed UserOp summary.
 * Fails closed on any mismatch.
 */
export function verifyApprovalWysiwys(
  record,
  { expectedSummaryHash = '', op = null, chainId = null, simulationDiff = null, planGraph = null } = {},
) {
  if (!record || typeof record !== 'object') {
    throw new Error('WYSIWYS_TAMPER: approval record is missing.');
  }
  const storedHash = String(record.wysiwys_summary_hash || '').trim().toLowerCase();
  if (record.decision && record.decision.digest) {
    const recomputedDigest = approvalDigest(record).toLowerCase();
    if (String(record.decision.digest).toLowerCase() !== recomputedDigest) {
      throw new Error(
        `WYSIWYS_TAMPER: approval ${record.approval_id} digest mismatch — approval record was modified after operator signed it.`,
      );
    }
  }
  if (expectedSummaryHash) {
    if (!storedHash || !summaryHashesEqual(expectedSummaryHash, storedHash)) {
      throw new Error(
        `WYSIWYS_TAMPER: approval ${record.approval_id} summaryHash (${storedHash || 'none'}) does not match expected ${expectedSummaryHash}.`,
      );
    }
  }
  if (op) {
    if (!storedHash) {
      throw new Error(
        `WYSIWYS_TAMPER: approval ${record.approval_id} has no bound wysiwys_summary_hash (fail-closed).`,
      );
    }
    const check = verifyWysiwysSummary(storedHash, {
      userOp: op,
      chainId: chainId != null ? chainId : record.chain_id,
      userOpHash: record.user_op_hash,
      simulationDiff: simulationDiff !== undefined && simulationDiff !== null ? simulationDiff : record.simulation_diff,
      planGraph: planGraph !== undefined && planGraph !== null ? planGraph : record.plan_graph,
    });
    if (!check.ok) {
      throw new Error(check.error);
    }
  }
  return { ok: true, summaryHash: storedHash };
}

function summarizeDecodedCalls(op) {
  try {
    const decoded = decodeCallData(op.callData);
    return (decoded.calls || []).map((c) => {
      const base = {
        to: String(c.to || '').toLowerCase(),
        value_wei: BigInt(c.value || 0n).toString(),
        data: String(c.data || '0x'),
      };
      try {
        const inner = decodeKnownInnerCall(c.data, 0);
        if (inner.kind === 'transfer') {
          return { ...base, kind: 'erc20_transfer', recipient: inner.to, amount: inner.amount.toString() };
        }
        if (inner.kind === 'approve' || inner.kind === 'increaseAllowance') {
          return { ...base, kind: inner.kind, spender: inner.spender, amount: inner.amount.toString() };
        }
        if (inner.kind === 'withdrawTo') {
          return { ...base, kind: 'ep_withdrawTo', recipient: inner.to, amount: inner.amount.toString() };
        }
        if (inner.kind === 'empty') {
          return { ...base, kind: 'native_transfer' };
        }
        return { ...base, kind: inner.kind, selector: inner.selector || '' };
      } catch {
        return { ...base, kind: 'raw' };
      }
    });
  } catch {
    return [];
  }
}

function writeRecord(record, homeDir) {
  const dir = approvalsDir(homeDir);
  mkdirSync(dir, { recursive: true });
  try {
    chmodSync(dir, 0o700);
  } catch {
  }
  const p = approvalRecordPath(record.approval_id, homeDir);
  writeFileSync(p, JSON.stringify(record, null, 2) + '\n', { mode: 0o600 });
  chmodSync(p, 0o600);
  return record;
}

function readRecordUnlocked(id, homeDir) {
  const p = approvalRecordPath(id, homeDir);
  if (!existsSync(p)) return null;
  try {
    return JSON.parse(readFileSync(p, 'utf8'));
  } catch {
    throw new Error(`approval: corrupt approval record at ${p}.`);
  }
}

function maybeExpireUnlocked(rec, now, homeDir) {
  if (!rec) return null;
  if ((rec.status === 'pending' || rec.status === 'approved') && now >= Number(rec.expires_at || 0)) {
    rec.status = 'expired';
    rec.expired_at = now;
    writeRecord(rec, homeDir);
    recordAuditSafe(
      {
        event: 'APPROVAL_EXPIRED',
        chain_id: rec.chain_id,
        account: rec.sender,
        user_op_hash: rec.user_op_hash,
        approval_id: rec.approval_id,
        policy_hash: rec.policy_hash,
        actor: 'system',
        decision: 'EXPIRED',
        result: 'expired',
        details: { expires_at: rec.expires_at },
      },
      { homeDir, now },
    );
  }
  return rec;
}

/**
 * Enqueue a deterministic pending approval bound to userOpHash.
 * Idempotent if already pending and unexpired. Refuses consumed/rejected/expired replays.
 */
export function enqueueApproval({
  userOpHash,
  chainId,
  op,
  policyHash = '',
  triggers = [],
  reason = '',
  decodedCalls = null,
  simulationDiff = null,
  intent = null,
  intentHash = '',
  planGraph = null,
  wysiwys = null,
  signerRequested = 'auto',
  ttlSeconds = DEFAULT_APPROVAL_TTL_SECONDS,
  now = Date.now(),
  homeDir = blacksmithHome(),
}) {
  const hash = String(userOpHash || '').trim().toLowerCase();
  const id = approvalIdForHash(hash);

  let resolvedWysiwys = null;
  if (op) {
    resolvedWysiwys = buildWysiwysSummary({
      userOp: op,
      chainId,
      userOpHash: hash,
      simulationDiff,
      planGraph,
    });
    if (wysiwys && wysiwys.summaryHash && !summaryHashesEqual(wysiwys.summaryHash, resolvedWysiwys.summaryHash)) {
      throw new Error(
        `WYSIWYS_TAMPER: supplied summaryHash ${wysiwys.summaryHash} does not match canonical summary ${resolvedWysiwys.summaryHash} for UserOp.`,
      );
    }
  } else if (wysiwys && wysiwys.summaryHash) {
    resolvedWysiwys = wysiwys;
  }

  return withApprovalsLock(homeDir, () => {
    const existing = maybeExpireUnlocked(readRecordUnlocked(id, homeDir), now, homeDir);
    if (existing) {
      if (existing.status === 'pending') return { record: existing, created: false };
      if (existing.status === 'approved') return { record: existing, created: false };
      if (existing.status === 'consumed') {
        throw new Error(`Approval ${id} for userOpHash ${hash} was already consumed (replay blocked).`);
      }
      if (existing.status === 'rejected') {
        throw new Error(`Approval ${id} for userOpHash ${hash} was rejected by an operator.`);
      }
      if (existing.status === 'expired') {
        throw new Error(`Approval ${id} for userOpHash ${hash} has expired. Rebuild a fresh UserOp.`);
      }
    }

    const ttlMs = Math.max(1, Number(ttlSeconds || DEFAULT_APPROVAL_TTL_SECONDS)) * 1000;
    const record = {
      version: 1,
      approval_id: id,
      user_op_hash: hash,
      chain_id: chainId != null ? Number(chainId) : null,
      sender: String((op && op.sender) || '').toLowerCase(),
      nonce: op && op.nonce != null ? BigInt(op.nonce).toString() : '0',
      status: 'pending',
      created_at: now,
      expires_at: now + ttlMs,
      policy_hash: String(policyHash || '').toLowerCase(),
      triggers: Array.isArray(triggers) ? [...triggers] : [],
      reason: String(reason || (Array.isArray(triggers) ? triggers.join('; ') : '')),
      decoded_calls: Array.isArray(decodedCalls) ? decodedCalls : op ? summarizeDecodedCalls(op) : [],
      simulation_diff: simulationDiff || null,
      intent: intent || null,
      intent_hash: String(intentHash || ''),
      plan_graph: (resolvedWysiwys && resolvedWysiwys.canonicalPayload && resolvedWysiwys.canonicalPayload.plan_graph) || planGraph || null,
      wysiwys_summary_hash: resolvedWysiwys ? resolvedWysiwys.summaryHash : '',
      wysiwys_summary: resolvedWysiwys ? resolvedWysiwys.summaryText : '',
      wysiwys_lines: resolvedWysiwys ? resolvedWysiwys.summaryLines : [],
      signer_requested: String(signerRequested || 'auto'),
      decision: null,
      consumed_at: null,
      submitted_at: null,
      tx_hash: '',
    };

    writeRecord(record, homeDir);
    recordAuditSafe(
      {
        event: 'APPROVAL_ENQUEUE',
        chain_id: record.chain_id,
        account: record.sender,
        user_op_hash: record.user_op_hash,
        approval_id: record.approval_id,
        policy_hash: record.policy_hash,
        actor: 'system',
        decision: 'APPROVE',
        result: 'pending_approval',
        details: {
          triggers: record.triggers,
          expires_at: record.expires_at,
          call_count: record.decoded_calls.length,
          state_diff_hash: (record.simulation_diff && record.simulation_diff.stateDiffHash) || '',
          wysiwys_summary_hash: record.wysiwys_summary_hash || '',
        },
      },
      { homeDir, now },
    );
    return { record, created: true };
  });
}

export function getApproval(idOrHash, { now = Date.now(), homeDir = blacksmithHome() } = {}) {
  const id = resolveId(idOrHash);
  return withApprovalsLock(homeDir, () => maybeExpireUnlocked(readRecordUnlocked(id, homeDir), now, homeDir));
}

export function listApprovals({ status = '', now = Date.now(), homeDir = blacksmithHome() } = {}) {
  const dir = approvalsDir(homeDir);
  if (!existsSync(dir)) return [];
  const want = String(status || '').trim().toLowerCase();
  return withApprovalsLock(homeDir, () => {
    const files = readdirSync(dir).filter((f) => /^apr_[0-9a-f]{16}\.json$/.test(f));
    const out = [];
    for (const f of files) {
      const id = f.slice(0, -5);
      const rec = maybeExpireUnlocked(readRecordUnlocked(id, homeDir), now, homeDir);
      if (!rec) continue;
      if (want && rec.status !== want) continue;
      out.push(rec);
    }
    out.sort((a, b) => Number(b.created_at || 0) - Number(a.created_at || 0));
    return out;
  });
}

/**
 * Approve a pending request with owner keystore ECDSA signature or an external
 * hardware/passkey co-signer hook. Verifies the attestation before transitioning
 * pending -> approved. Never logs raw signatures.
 */
export async function approveRequest(
  idOrHash,
  {
    approver = '',
    expectedOwner = '',
    expectedSummaryHash = '',
    signature = '',
    keystoreFile = '',
    passwordFile = '',
    cosigner = null,
    note = '',
    now = Date.now(),
    homeDir = blacksmithHome(),
  } = {},
) {
  const id = resolveId(idOrHash);

  // Read and validate pending state before invoking any external co-signer hook.
  const snapshot = getApproval(id, { now, homeDir });
  if (!snapshot) throw new Error(`Approval ${id} not found.`);
  if (snapshot.status === 'expired') throw new Error(`Approval ${id} has expired and cannot be approved.`);
  if (snapshot.status === 'rejected') throw new Error(`Approval ${id} was already rejected.`);
  if (snapshot.status === 'consumed') throw new Error(`Approval ${id} was already consumed.`);
  if (snapshot.status === 'approved') throw new Error(`Approval ${id} is already approved.`);
  if (expectedSummaryHash) {
    verifyApprovalWysiwys(snapshot, { expectedSummaryHash });
  }

  const digest = approvalDigest(snapshot);
  const ownerExpected = resolvePolicyOwner(expectedOwner);

  let verifiedBy = '';
  let method = '';
  let sigSha256 = '';

  if (typeof cosigner === 'function') {
    const res = await cosigner({ approvalId: id, digest, record: snapshot });
    if (!res || typeof res !== 'object') {
      throw new Error('approval: co-signer hook returned an invalid response.');
    }
    const signerAddr = String(res.signer || approver || '').trim().toLowerCase();
    if (!signerAddr) throw new Error('approval: co-signer hook did not return a signer identifier.');
    if (res.signature) {
      if (!isAddress(signerAddr)) throw new Error(`approval: co-signer ECDSA signer "${signerAddr}" is not a valid address.`);
      if (ownerExpected && signerAddr !== ownerExpected) {
        throw new Error(`approval: co-signer ${signerAddr} does not match expected owner ${ownerExpected}.`);
      }
      if (!castVerify(signerAddr, digest, res.signature, { personal: true })) {
        throw new Error('approval: co-signer ECDSA signature verification failed.');
      }
      sigSha256 = '0x' + createHash('sha256').update(res.signature, 'utf8').digest('hex');
      verifiedBy = signerAddr;
      method = String(res.method || 'cosigner-ecdsa');
    } else if (res.verified === true) {
      if (ownerExpected && isAddress(signerAddr) && signerAddr !== ownerExpected) {
        throw new Error(`approval: co-signer ${signerAddr} does not match expected owner ${ownerExpected}.`);
      }
      verifiedBy = signerAddr;
      method = String(res.method || 'cosigner-hook');
      if (res.attestation) {
        sigSha256 = '0x' + createHash('sha256').update(String(res.attestation), 'utf8').digest('hex');
      }
    } else {
      throw new Error('approval: co-signer hook did not provide a valid signature or verified: true attestation.');
    }
  } else if (keystoreFile && passwordFile) {
    const signerAddr = castKeyAddress(keystoreFile, passwordFile).toLowerCase();
    if (ownerExpected && signerAddr !== ownerExpected) {
      throw new Error(`approval: keystore address ${signerAddr} does not match expected owner ${ownerExpected}.`);
    }
    const sig = castSign(keystoreFile, passwordFile, digest, { personal: true });
    if (!castVerify(signerAddr, digest, sig, { personal: true })) {
      throw new Error('approval: owner keystore signature self-check failed.');
    }
    sigSha256 = '0x' + createHash('sha256').update(sig, 'utf8').digest('hex');
    verifiedBy = signerAddr;
    method = 'owner-keystore';
  } else if (signature) {
    const signerAddr = String(approver || ownerExpected || '').trim().toLowerCase();
    if (!isAddress(signerAddr)) {
      throw new Error('approval: verifying a signature requires a valid approver or owner address.');
    }
    if (ownerExpected && signerAddr !== ownerExpected) {
      throw new Error(`approval: approver ${signerAddr} does not match expected owner ${ownerExpected}.`);
    }
    if (!castVerify(signerAddr, digest, signature, { personal: true })) {
      throw new Error('approval: owner ECDSA signature verification failed.');
    }
    sigSha256 = '0x' + createHash('sha256').update(signature, 'utf8').digest('hex');
    verifiedBy = signerAddr;
    method = 'owner-signature';
  } else {
    throw new Error(
      'approval: approving requires an owner keystore signature, a verified ECDSA signature, or a hardware/passkey co-signer hook.',
    );
  }

  return withApprovalsLock(homeDir, () => {
    const rec = maybeExpireUnlocked(readRecordUnlocked(id, homeDir), now, homeDir);
    if (!rec) throw new Error(`Approval ${id} not found.`);
    if (rec.status !== 'pending') {
      throw new Error(`Approval ${id} is "${rec.status}" and cannot be approved.`);
    }
    rec.status = 'approved';
    rec.decision = {
      by: verifiedBy,
      method,
      at: now,
      note: String(note || ''),
      digest,
      signature_sha256: sigSha256,
    };
    writeRecord(rec, homeDir);
    recordAuditSafe(
      {
        event: 'APPROVAL_APPROVED',
        chain_id: rec.chain_id,
        account: rec.sender,
        user_op_hash: rec.user_op_hash,
        approval_id: rec.approval_id,
        policy_hash: rec.policy_hash,
        actor: `operator:${verifiedBy}`,
        decision: 'APPROVED',
        result: 'approved',
        details: {
          method,
          digest,
          signature_sha256: sigSha256,
          note: String(note || ''),
        },
      },
      { homeDir, now },
    );
    return rec;
  });
}

export function rejectRequest(
  idOrHash,
  { approver = 'operator', note = '', now = Date.now(), homeDir = blacksmithHome() } = {},
) {
  const id = resolveId(idOrHash);
  return withApprovalsLock(homeDir, () => {
    const rec = maybeExpireUnlocked(readRecordUnlocked(id, homeDir), now, homeDir);
    if (!rec) throw new Error(`Approval ${id} not found.`);
    if (rec.status === 'consumed') throw new Error(`Approval ${id} was already consumed.`);
    if (rec.status === 'expired') throw new Error(`Approval ${id} has already expired.`);
    if (rec.status === 'rejected') return rec;

    rec.status = 'rejected';
    rec.decision = {
      by: String(approver || 'operator'),
      method: 'reject',
      at: now,
      note: String(note || ''),
    };
    writeRecord(rec, homeDir);
    recordAuditSafe(
      {
        event: 'APPROVAL_REJECTED',
        chain_id: rec.chain_id,
        account: rec.sender,
        user_op_hash: rec.user_op_hash,
        approval_id: rec.approval_id,
        policy_hash: rec.policy_hash,
        actor: `operator:${rec.decision.by}`,
        decision: 'REJECTED',
        result: 'rejected',
        details: { note: rec.decision.note },
      },
      { homeDir, now },
    );
    return rec;
  });
}

/**
 * Atomically consume an approved request for signing (single-use, no replay).
 * Verifies WYSIWYS summaryHash and approval digest integrity before consuming.
 */
export function consumeApprovalForSign(
  userOpHash,
  {
    actor = 'system',
    expectedSummaryHash = '',
    op = null,
    chainId = null,
    simulationDiff = null,
    planGraph = null,
    now = Date.now(),
    homeDir = blacksmithHome(),
  } = {},
) {
  const id = approvalIdForHash(userOpHash);
  return withApprovalsLock(homeDir, () => {
    const rec = maybeExpireUnlocked(readRecordUnlocked(id, homeDir), now, homeDir);
    if (!rec) return null;
    if (rec.status === 'expired') {
      throw new Error(`Approval ${id} has expired. Rebuild a fresh UserOp.`);
    }
    if (rec.status === 'rejected') {
      throw new Error(`Approval ${id} was rejected by an operator.`);
    }
    if (rec.status === 'consumed') {
      throw new Error(`Approval ${id} was already consumed (replay blocked).`);
    }
    if (rec.status !== 'approved') return null;

    verifyApprovalWysiwys(rec, { expectedSummaryHash, op, chainId, simulationDiff, planGraph });

    rec.status = 'consumed';
    rec.consumed_at = now;
    writeRecord(rec, homeDir);
    recordAuditSafe(
      {
        event: 'APPROVAL_CONSUMED',
        chain_id: rec.chain_id,
        account: rec.sender,
        user_op_hash: rec.user_op_hash,
        approval_id: rec.approval_id,
        policy_hash: rec.policy_hash,
        actor,
        decision: 'CONSUMED',
        result: 'ok',
        details: { stage: 'sign', wysiwys_summary_hash: rec.wysiwys_summary_hash || '' },
      },
      { homeDir, now },
    );
    return rec;
  });
}

/**
 * Atomically claim the single live submission slot for an approved UserOp.
 * Allows either an approval consumed during signUserOp (not yet submitted) OR
 * an approved record not yet consumed. Blocks any second live submission (no replay).
 */
export function claimApprovalForSubmit(
  userOpHash,
  {
    actor = 'system',
    txHash = '',
    expectedSummaryHash = '',
    op = null,
    chainId = null,
    simulationDiff = null,
    planGraph = null,
    now = Date.now(),
    homeDir = blacksmithHome(),
  } = {},
) {
  const id = approvalIdForHash(userOpHash);
  return withApprovalsLock(homeDir, () => {
    const rec = maybeExpireUnlocked(readRecordUnlocked(id, homeDir), now, homeDir);
    if (!rec) return null;
    if (rec.status === 'expired') {
      throw new Error(`Approval ${id} has expired. Rebuild a fresh UserOp.`);
    }
    if (rec.status === 'rejected') {
      throw new Error(`Approval ${id} was rejected by an operator.`);
    }
    if (rec.submitted_at) {
      throw new Error(`Approval ${id} was already used for a live submission (replay blocked).`);
    }
    if (rec.status !== 'approved' && rec.status !== 'consumed') return null;

    verifyApprovalWysiwys(rec, { expectedSummaryHash, op, chainId, simulationDiff, planGraph });

    rec.status = 'consumed';
    if (!rec.consumed_at) rec.consumed_at = now;
    rec.submitted_at = now;
    if (txHash) rec.tx_hash = String(txHash).toLowerCase();
    writeRecord(rec, homeDir);
    recordAuditSafe(
      {
        event: 'APPROVAL_CONSUMED',
        chain_id: rec.chain_id,
        account: rec.sender,
        user_op_hash: rec.user_op_hash,
        approval_id: rec.approval_id,
        policy_hash: rec.policy_hash,
        tx_hash: rec.tx_hash,
        actor,
        decision: 'CONSUMED',
        result: 'ok',
        details: { stage: 'submit', wysiwys_summary_hash: rec.wysiwys_summary_hash || '' },
      },
      { homeDir, now },
    );
    return rec;
  });
}
