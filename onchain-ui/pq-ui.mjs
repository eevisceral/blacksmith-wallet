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
import { localVault, confirmDestination } from './pq-create2.mjs';
import { executionRevert, getRpcAlts, jrpc, jrpcAt } from './rpc.mjs';
import { $, esc, fmtAmt, hex, short, word } from './util.mjs';
import { readAccount } from './account.mjs';
import {
  ETHEREUM_L1_CHAIN_ID,
  GAS_BOUNDS,
  OP_KIND,
  OP_KIND_NAME,
  PROTOCOL_VERSION,
  TIMING,
} from '../pq-protocol/constants.mjs';
import {
  buildPossessionMessages,
  bytesToHex,
  computeOperationId,
  encodeOperation,
  normalizeAddress,
  normalizeBytes32,
} from '../pq-protocol/codec.mjs';
import {
  encodeCreateVaultCall,
  encodeEnvelopeCall,
  encodeExpireRecoveryCall,
  encodeFinalizeRecoveryCall,
} from '../pq-protocol/abi.mjs';
import {
  FIRST_RELEASE_FACTORY_ADDRESS,
  FIRST_RELEASE_PROFILE_ID,
  FIRST_RELEASE_VAULT_CODE_HASH,
} from '../pq-protocol/manifest.mjs';
import {
  EVIDENCE_STATE,
  checkGasBounds,
  evaluateChainEvidence,
  evaluateRetryGuardrail,
  fetchFinalizedCheckpoint,
  inspectVaultAtPinnedBlock,
} from '../pq-protocol/evidence.mjs';
import {
  DEFAULT_SIGNER_URL,
  downloadJsonFile,
  handoffToSignerDaemon,
  normalizeLocalSignerUrl,
  parseSignedEnvelopeText,
  pingSignerDaemon,
} from './pq-bridge.mjs';
import { loadPqJournal, loadPqPrefs, savePqPrefs, upsertPqJournalEntry } from './pq-state.mjs';
import {
  clearMigrationJournal,
  loadMigrationJournal,
  migrationStatus,
  planV1Migration,
  saveMigrationJournal,
} from './pq-migrate.mjs';

const BADGE_LABEL = {
  [EVIDENCE_STATE.VERIFIED]: 'Verified',
  [EVIDENCE_STATE.DEGRADED]: 'Needs verification',
  [EVIDENCE_STATE.DISPUTED]: 'Disputed',
  [EVIDENCE_STATE.RECONCILING]: 'Reconciling',
  Unchecked: 'Unchecked',
};

const EVIDENCE_COPY = {
  [EVIDENCE_STATE.VERIFIED]: 'Ethereum L1 finality confirmed. Protected by FIPS 205 SLH-DSA keys.',
  [EVIDENCE_STATE.DEGRADED]:
    'Chain evidence is stale or uncorroborated. Set a Custom RPC or Alchemy key in the header, then refresh.',
  [EVIDENCE_STATE.DISPUTED]:
    'Chain evidence failed safety checks. Do not fund or sign until network, codeHash, and finality match Ethereum L1.',
  [EVIDENCE_STATE.RECONCILING]:
    'Chain state is reconciling after a recent change. Wait a moment and refresh.',
  Unchecked: 'Enter an Ethereum L1 vault address below to verify finality and balance.',
};

const SUBMIT_LABEL = {
  PAY: 'Simulate & send ETH',
  ROTATE: 'Simulate & submit key rotation',
  START_RECOVERY: 'Simulate & start recovery',
  CANCEL_RECOVERY: 'Simulate & cancel recovery',
  VOID: 'Simulate & cancel pending op',
};

let ctx = null;
let currentInfo = null;
let lastDraft = null;
let lastMigPlan = null;
let batchMode = false;
let inspectGen = 0;

const val = (id) => ($(id)?.value || '').trim();

function setFieldErr(inputIds, errId, msg) {
  const err = $(errId);
  if (err) {
    err.textContent = msg || '';
    err.hidden = !msg;
  }
  const list = Array.isArray(inputIds) ? inputIds : [inputIds];
  for (const id of list) {
    const input = $(id);
    if (!input) continue;
    if (msg) input.setAttribute('aria-invalid', 'true');
    else input.removeAttribute('aria-invalid');
  }
  return !msg;
}

function setSetupOpen(open) {
  const box = $('pqSetupBox');
  const btn = $('pqSetupToggle');
  if (box) box.hidden = !open;
  if (btn) btn.setAttribute('aria-expanded', String(Boolean(open)));
}

function setReceiveOpen(open) {
  const box = $('pqReceiveBox');
  const btn = $('pqReceiveToggle');
  if (box) box.hidden = !open;
  if (btn) btn.setAttribute('aria-expanded', String(Boolean(open)));
}

function validateVaultField() {
  const v = val('pqVaultIn');
  if (!v) return setFieldErr('pqVaultIn', 'pqVaultErr', '');
  return setFieldErr('pqVaultIn', 'pqVaultErr', isAddress(v) ? '' : 'Enter a valid Ethereum address (0x + 40 hex characters).');
}

function validateCodeHashField() {
  const v = val('pqCodeHashIn');
  if (!v) return setFieldErr('pqCodeHashIn', 'pqCodeHashErr', '');
  const ok = /^0x[0-9a-fA-F]{64}$/.test(v);
  return setFieldErr('pqCodeHashIn', 'pqCodeHashErr', ok ? '' : 'Expected 32-byte keccak256 hex (0x + 64 hex characters).');
}

function validateBeaconUrlField() {
  const v = val('pqBeaconIn');
  if (!v) return setFieldErr('pqBeaconIn', 'pqBeaconErr', '');
  try {
    const u = new URL(v);
    if (u.protocol !== 'http:' && u.protocol !== 'https:') {
      return setFieldErr('pqBeaconIn', 'pqBeaconErr', 'Beacon API URL must start with http:// or https://.');
    }
    return setFieldErr('pqBeaconIn', 'pqBeaconErr', '');
  } catch {
    return setFieldErr('pqBeaconIn', 'pqBeaconErr', 'Enter a valid Beacon API URL (e.g. http://127.0.0.1:5052).');
  }
}

function validateSinglePayFields() {
  const to = val('pqToIn');
  const amt = val('pqAmtIn');
  if (!to && !amt) return setFieldErr(['pqToIn', 'pqAmtIn'], 'pqLegsErr', '');
  if (to && !isAddress(to)) {
    return setFieldErr('pqToIn', 'pqLegsErr', 'Enter a valid recipient address (0x + 40 hex characters).');
  }
  setFieldErr('pqToIn', 'pqLegsErr', '');
  if (amt) {
    try {
      if (parseAmt(amt, 18) <= 0n) return setFieldErr('pqAmtIn', 'pqLegsErr', 'Amount must be greater than 0.');
    } catch {
      return setFieldErr('pqAmtIn', 'pqLegsErr', 'Enter a valid ETH amount.');
    }
  }
  return setFieldErr(['pqToIn', 'pqAmtIn'], 'pqLegsErr', '');
}

function validateLegsField() {
  if (!batchMode) return validateSinglePayFields();
  const raw = ($('pqLegsIn')?.value || '').trim();
  if (!raw) return setFieldErr('pqLegsIn', 'pqLegsErr', '');
  const lines = raw.split('\n').map((l) => l.trim()).filter(Boolean);
  if (lines.length > 8) return setFieldErr('pqLegsIn', 'pqLegsErr', 'Maximum 8 recipients per batch send.');
  for (let i = 0; i < lines.length; i++) {
    const parts = lines[i].split(/[,\s]+/).filter(Boolean);
    if (parts.length < 2) {
      return setFieldErr('pqLegsIn', 'pqLegsErr', `Line ${i + 1}: use "0xRecipient, amountETH" (e.g. 0x…, 0.1).`);
    }
    if (!isAddress(parts[0])) {
      return setFieldErr('pqLegsIn', 'pqLegsErr', `Line ${i + 1}: invalid recipient address.`);
    }
    try {
      const amt = parseAmt(parts[1], 18);
      if (amt <= 0n) return setFieldErr('pqLegsIn', 'pqLegsErr', `Line ${i + 1}: amount must be greater than 0.`);
    } catch {
      return setFieldErr('pqLegsIn', 'pqLegsErr', `Line ${i + 1}: invalid ETH amount.`);
    }
  }
  return setFieldErr('pqLegsIn', 'pqLegsErr', '');
}

function validateSignerUrlField() {
  const v = val('pqSignerUrl');
  if (!v) return setFieldErr('pqSignerUrl', 'pqSignerUrlErr', '');
  try {
    normalizeLocalSignerUrl(v);
    return setFieldErr('pqSignerUrl', 'pqSignerUrlErr', '');
  } catch (e) {
    return setFieldErr('pqSignerUrl', 'pqSignerUrlErr', e.message);
  }
}

function syncStepButtons() {
  const hasDraft = Boolean(lastDraft);
  let signedKind;
  if (val('pqSignedIn')) {
    try {
      signedKind = OP_KIND_NAME[parseSignedEnvelopeText(val('pqSignedIn')).decoded.opKind];
    } catch {
      setSignStep('Invalid signed envelope. Check the imported file or pasted JSON.');
      if ($('pqSubmitBtn')) $('pqSubmitBtn').disabled = true;
      return;
    }
  }
  const hasSigned = Boolean(signedKind);
  if ($('pqExportBtn')) $('pqExportBtn').disabled = !hasDraft;
  if ($('pqHandoffBtn')) $('pqHandoffBtn').disabled = !hasDraft;
  const sub = $('pqSubmitBtn');
  if (sub) {
    sub.disabled = !hasSigned;
    const kind = signedKind || lastDraft?.kind || 'PAY';
    sub.textContent = SUBMIT_LABEL[kind] || 'Simulate & send ETH';
  }
  if (hasSigned) setSignStep('Step 3 of 3 · Signed — ready to send');
  else if (hasDraft) setSignStep(`Step 2 of 3 · ${lastDraft.kind} drafted — sign to continue`);
  else setSignStep('Step 1 of 3 · Draft');
}

function syncRecoveryButtons() {
  const fin = $('pqFinalizeBtn');
  const exp = $('pqExpireBtn');
  if (!currentInfo?.deployed || !currentInfo?.state?.recoveryActive || !currentInfo?.pending) {
    if (fin) fin.disabled = true;
    if (exp) exp.disabled = true;
    return;
  }
  const nowBlk = Number(currentInfo.evidence.blockTimestamp || Math.floor(Date.now() / 1000));
  const eligible = Number(currentInfo.pending.eligibleAt);
  const expires = Number(currentInfo.pending.expiresAt);
  if (fin) fin.disabled = !(nowBlk >= eligible && nowBlk < expires);
  if (exp) exp.disabled = !(nowBlk >= expires);
}

function invalidateEvidence(reason = '') {
  inspectGen++;
  lastMigPlan = null;
  if ($('pqMigRun')) $('pqMigRun').disabled = true;
  if ($('pqMigOut')) $('pqMigOut').innerHTML = '';
  if ($('pqMigReset')) $('pqMigReset').disabled = true;
  if (!currentInfo) return;
  currentInfo = null;
  if ($('pqReceiveToggle')) $('pqReceiveToggle').hidden = true;
  setReceiveOpen(false);
  if ($('pqRecBox')) $('pqRecBox').hidden = true;
  syncRecoveryButtons();
  if (ctx.getChainId() === 1) {
    setBadge(reason ? EVIDENCE_STATE.DEGRADED : 'Unchecked', reason ? [reason] : []);
  }
}

function invalidateDraft() {
  if ($('pqSignedIn')) $('pqSignedIn').value = '';
  lastDraft = null;
  if ($('pqDraftBox')) $('pqDraftBox').hidden = true;
  if ($('pqDraftOut')) $('pqDraftOut').value = '';
  syncStepButtons();
}

function shortHex(s, head = 10, tail = 6) {
  const t = String(s || '');
  return t.length > head + tail + 1 ? `${t.slice(0, head)}…${t.slice(-tail)}` : t || '-';
}

function fmtUtc(ts) {
  const n = Number(ts);
  if (!n) return '-';
  return new Date(n * 1000).toISOString().replace('T', ' ').slice(0, 16) + ' UTC';
}

function txLink(hash) {
  return `<a class="mono" href="https://etherscan.io/tx/${esc(hash)}" target="_blank" rel="noopener">${esc(shortHex(hash))}</a>`;
}

async function ensureExclusiveReady() {
  if (ctx.ensureRpc) await ctx.ensureRpc();
  if (!ctx.getRpcUrl()) throw new Error('No RPC URL available.');
}

async function rpcCall(method, params) {
  if (!ctx.getRpcUrl()) await ensureExclusiveReady();
  return jrpc(ctx.getRpcUrl(), method, params);
}

function setBadge(state, reasons = []) {
  const canonical = state || 'Unchecked';
  const el = $('pqEvBadge');
  if (el) {
    el.textContent = BADGE_LABEL[canonical] || canonical;
    el.dataset.state = canonical.toLowerCase();
  }
  const note = $('pqEvExplain');
  if (note) {
    const base = EVIDENCE_COPY[canonical] || EVIDENCE_COPY.Unchecked;
    note.textContent = reasons.length ? `${base} ${reasons.join(' ')}` : base;
  }
}

function serializeSignedEnvelope(env) {
  return JSON.stringify(
    { version: env.version, operationId: env.operationId, opHex: env.opHex, signatures: env.signatures },
    null,
    2
  );
}

function setSignStep(text) {
  const el = $('pqSignStatus');
  if (el) el.textContent = text;
}

function bindAsync(id, fn, fallbackErr) {
  const btn = $(id);
  if (!btn) return;
  btn.onclick = async () => {
    if (btn.disabled) return;
    btn.disabled = true;
    btn.setAttribute('aria-busy', 'true');
    try {
      await fn();
    } catch (e) {
      ctx.setStatus((e && e.message) || fallbackErr, 'err');
    } finally {
      btn.removeAttribute('aria-busy');
      if (id === 'pqMigRun') {
        btn.disabled = !(lastMigPlan && lastMigPlan.ok && lastMigPlan.nextStep && lastMigPlan.nextStep.status !== 'submitted');
      } else if (id === 'pqHandoffBtn') {
        syncStepButtons();
      } else if (id === 'pqSubmitBtn') {
        syncStepButtons();
      } else if (id === 'pqFinalizeBtn' || id === 'pqExpireBtn') {
        syncRecoveryButtons();
      } else {
        btn.disabled = false;
      }
    }
  };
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
    .map((r) => {
      const ref = r.txHash ? txLink(r.txHash) : `<span class="mono muted">${esc(shortHex(r.id || ''))}</span>`;
      return `<li class="pq-jrow"><span class="mono">${esc(r.kind || 'OP')}</span><span class="badge quiet">${esc(r.status || 'draft')}</span>${ref}</li>`;
    })
    .join('');
}

function renderVaultInfo(info) {
  currentInfo = info;
  const chainId = ctx.getChainId();
  if ($('pqBaseWarn')) $('pqBaseWarn').hidden = chainId === 1;
  setBadge(
    info ? info.evidence.state : chainId === 1 ? 'Unchecked' : EVIDENCE_STATE.DISPUTED,
    info ? info.evidence.reasons : []
  );

  if (info?.evidence?.customDeployment) {
    $('pqEvBadge').textContent = 'Custom code hash';
    if ($('pqEvExplain')) $('pqEvExplain').textContent = 'Custom deployment. Not independently verified for migration.';
  }
  const bal = $('pqBalance');
  const out = $('pqStateOut');
  const dl = $('pqStatusGrid');
  const bar = $('pqVaultBar');
  const recToggle = $('pqReceiveToggle');
  const recWrap = $('pqRecBox');

  if (!info) {
    if (bal) bal.textContent = '—';
    if (out) {
      out.hidden = true;
      out.textContent = '';
    }
    if (dl) dl.hidden = true;
    if (bar) bar.hidden = true;
    if (recToggle) recToggle.hidden = true;
    setReceiveOpen(false);
    if (recWrap) recWrap.hidden = true;
    if (chainId === 1) setSetupOpen(true);
    syncRecoveryButtons();
    return;
  }

  if (bar) bar.hidden = false;
  if ($('pqVaultShort')) {
    $('pqVaultShort').textContent = short(info.vault);
    $('pqVaultShort').title = info.vault;
  }
  const open = $('pqOpenVault');
  if (open) {
    open.href = `https://etherscan.io/address/${info.vault}`;
    open.removeAttribute('aria-disabled');
    open.tabIndex = 0;
  }

  if (info.deployed && info.state) {
    if (bal) bal.textContent = `${fmtAmt(info.balanceWei, 18)} ETH`;
    if (out) out.hidden = true;
    if (dl) {
      const item = (k, v, cls = 'mono', title = '') =>
        `<div><dt>${k}</dt><dd class="${cls}"${title ? ` title="${esc(title)}"` : ''}>${esc(v)}</dd></div>`;
      dl.hidden = false;
      dl.innerHTML = [
        item(
          'L1 checkpoint',
          `block ${info.evidence.blockNumber ?? '-'} · finalized ${info.evidence.finalizedNumber ?? '-'}${info.evidence.checkpointVerified ? ' · Beacon verified' : ''}`
        ),
        item('Daily key', shortHex(info.state.dailyPkFingerprint, 12, 6), 'mono', info.state.dailyPkFingerprint),
        item('Recovery key', shortHex(info.state.recoveryPkFingerprint, 12, 6), 'mono', info.state.recoveryPkFingerprint),
        item(
          'Epoch & sequences',
          `epoch ${info.state.epoch} · ord ${info.state.ordinarySeq} · ctrl ${info.state.controlSeq} · rec ${info.state.recoverySeq}`
        ),
        item('Verifier & profile', `${short(info.verifier)} · ${shortHex(info.profileId, 10, 4)}`, 'mono', `${info.verifier} / ${info.profileId}`),
      ].join('');
    }

    if (info.state.recoveryActive && info.pending) {
      if (recWrap) recWrap.hidden = false;
      const nowBlk = Number(info.evidence.blockTimestamp || Math.floor(Date.now() / 1000));
      const phase =
        nowBlk >= Number(info.pending.expiresAt)
          ? 'Window expired — ready to clear'
          : nowBlk >= Number(info.pending.eligibleAt)
            ? 'Eligible to finalize now'
            : 'Waiting for 48h timelock';
      if ($('pqRecMeta')) {
        $('pqRecMeta').textContent =
          `${phase} · Pending ID ${shortHex(info.pending.pendingId)} · Eligible ${fmtUtc(info.pending.eligibleAt)} · Expires ${fmtUtc(info.pending.expiresAt)}`;
      }
      if ($('pqPendingIdIn')) $('pqPendingIdIn').value = info.pending.pendingId;
    } else if (recWrap) {
      recWrap.hidden = true;
    }
    syncRecoveryButtons();

    const verified = chainId === 1 && info.evidence.state === EVIDENCE_STATE.VERIFIED;
    if (recToggle) recToggle.hidden = !verified;
    if (verified) {
      if ($('pqReceiveAddr')) $('pqReceiveAddr').textContent = info.vault;
      setSetupOpen(false);
    } else {
      setReceiveOpen(false);
      setSetupOpen(true);
    }
  } else {
    if (bal) bal.textContent = '0 ETH';
    if (dl) dl.hidden = true;
    if (recToggle) recToggle.hidden = true;
    setReceiveOpen(false);
    if (recWrap) recWrap.hidden = true;
    if (out) {
      out.hidden = false;
      out.textContent = `Address ${short(info.vault)} has no deployed PQ Vault code on Ethereum L1. Do not send funds before deploying and verifying.`;
    }
    setSetupOpen(true);
    syncRecoveryButtons();
  }
  renderJournal(info.vault);
}

function corroborationCallers() {
  if (ctx.isExclusiveRpc()) return [];
  return getRpcAlts()
    .slice(0, 2)
    .map((url) => (method, params) => jrpc(url, method, params));
}

async function inspectAndPersist(rawVault) {
  const gen = ++inspectGen;
  await ensureExclusiveReady();
  const prefs = loadPqPrefs();
  const info = await inspectVaultAtPinnedBlock(rpcCall, rawVault, {
    expectedCodeHash: prefs.expectedCodeHash || FIRST_RELEASE_VAULT_CODE_HASH,
    priorFinalized: prefs.priorFinalized || null,
    beaconUrl: prefs.beaconUrl || null,
    corroborationRpcCalls: corroborationCallers(),
    exclusiveRpc: ctx.isExclusiveRpc(),
  });
  // A custom hash can support an explicit development deployment. It cannot
  // establish the identity of a first-release vault or authorize migration.
  if (info.deployed && info.evidence.state === EVIDENCE_STATE.VERIFIED) {
    if (info.codeHash === FIRST_RELEASE_VAULT_CODE_HASH) {
      await confirmDestination(independentReaders(), info.vault,
        { daily: info.state.dailyPk, recovery: info.state.recoveryPk, inspectOnly: true });
    } else {
      info.evidence.customDeployment = true;
    }
  }
  if (gen !== inspectGen || ctx.getChainId() !== 1) return info;
  if (info.evidence.state === EVIDENCE_STATE.VERIFIED && info.evidence.finalizedHash) {
    savePqPrefs({
      priorFinalized: { number: info.evidence.finalizedNumber, hash: info.evidence.finalizedHash },
    });
  }
  renderVaultInfo(info);
  return info;
}

async function inspectVault() {
  if (ctx.getChainId() !== 1) {
    inspectGen++;
    renderVaultInfo(null);
    ctx.setStatus('PQ Vaults live on Ethereum L1 only. Switch network to Ethereum.', 'err');
    return;
  }
  const rawVault = val('pqVaultIn');
  if (!isAddress(rawVault)) {
    setSetupOpen(true);
    setFieldErr('pqVaultIn', 'pqVaultErr', 'Enter a valid Ethereum address (0x + 40 hex characters).');
    ctx.setStatus('Enter a valid vault address (0x + 40 hex).', 'err');
    return;
  }
  if (!validateCodeHashField()) {
    ctx.setStatus('Expected runtime codeHash must be 32-byte hex (0x + 64 hex) or empty.', 'err');
    return;
  }
  if (!validateBeaconUrlField()) {
    ctx.setStatus('Beacon API URL must be a valid http:// or https:// URL or empty.', 'err');
    return;
  }
  setFieldErr('pqVaultIn', 'pqVaultErr', '');
  savePqPrefs({
    vault: rawVault,
    expectedCodeHash: val('pqCodeHashIn'),
    beaconUrl: val('pqBeaconIn'),
  });
  ctx.setStatus('Verifying vault at pinned L1 block…', 'wait');
  const gen = inspectGen + 1;
  let info;
  try {
    info = await inspectAndPersist(rawVault);
  } catch (e) {
    if (gen === inspectGen && ctx.getChainId() === 1) {
      const msg = (e && e.message) || 'Inspect failed.';
      renderVaultInfo(null);
      setBadge(EVIDENCE_STATE.DEGRADED, [msg]);
    }
    throw e;
  }
  if (gen !== inspectGen || ctx.getChainId() !== 1) return;
  const label = info.evidence.customDeployment ? 'Custom code hash' : BADGE_LABEL[info.evidence.state] || info.evidence.state;
  ctx.setStatus(`PQ Vault inspected (${label}).`, info.evidence.state === EVIDENCE_STATE.VERIFIED ? 'ok' : 'err');
}

function toggleSecurityFields() {
  const kind = $('pqOpKind')?.value || 'ROTATE';
  if ($('pqKeyFields')) $('pqKeyFields').hidden = kind !== 'ROTATE' && kind !== 'START_RECOVERY';
  if ($('pqMaskField')) $('pqMaskField').hidden = kind !== 'ROTATE';
  if ($('pqCancelField')) $('pqCancelField').hidden = kind !== 'CANCEL_RECOVERY';
}

function setBatchMode(next) {
  batchMode = Boolean(next);
  if ($('pqBatchToggle')) $('pqBatchToggle').setAttribute('aria-pressed', String(batchMode));
  if ($('pqSinglePay')) $('pqSinglePay').hidden = batchMode;
  if ($('pqBatchPay')) $('pqBatchPay').hidden = !batchMode;
  if (batchMode && !val('pqLegsIn') && val('pqToIn') && val('pqAmtIn')) {
    $('pqLegsIn').value = `${val('pqToIn')}, ${val('pqAmtIn')}`;
  } else if (!batchMode && !val('pqToIn') && !val('pqAmtIn') && val('pqLegsIn')) {
    const lines = val('pqLegsIn').split('\n').map((l) => l.trim()).filter(Boolean);
    if (lines.length === 1) {
      const parts = lines[0].split(/[,\s]+/).filter(Boolean);
      if (parts.length >= 2) {
        if ($('pqToIn')) $('pqToIn').value = parts[0];
        if ($('pqAmtIn')) $('pqAmtIn').value = parts[1];
      }
    }
  }
  setFieldErr(['pqToIn', 'pqAmtIn', 'pqLegsIn'], 'pqLegsErr', '');
}

function readPayLegs() {
  if (batchMode) {
    const rawLegs = ($('pqLegsIn')?.value || '').split('\n').map((l) => l.trim()).filter(Boolean);
    if (!rawLegs.length) throw new Error('Enter 1–8 recipients as "0xRecipient, amountETH" (one per line).');
    if (rawLegs.length > 8) throw new Error('Maximum 8 recipients per batch send.');
    return rawLegs.map((line, i) => {
      const parts = line.split(/[,\s]+/).filter(Boolean);
      if (parts.length !== 2) throw new Error(`Leg ${i + 1}: expected "0xRecipient, amountETH".`);
      const amount = parseAmt(parts[1], 18);
      if (amount <= 0n) throw new Error(`Leg ${i + 1}: amount must be greater than 0.`);
      return { recipient: normalizeAddress(parts[0]), amount };
    });
  }
  const to = val('pqToIn');
  const amt = val('pqAmtIn');
  if (!to) throw new Error('Enter a recipient address.');
  if (!amt) throw new Error('Enter an ETH amount.');
  const amount = parseAmt(amt, 18);
  if (amount <= 0n) throw new Error('Amount must be greater than 0.');
  return [{ recipient: normalizeAddress(to), amount }];
}

function draftRequest(explicitKind) {
  const kind = explicitKind || 'PAY';
  const vault = normalizeAddress(val('pqVaultIn'));
  const now = Math.floor(Date.now() / 1000);

  const opKind = OP_KIND[kind];
  const keyEpoch = val('pqEpochIn')
    ? BigInt(val('pqEpochIn'))
    : currentInfo?.state
      ? currentInfo.state.epoch
      : 0n;
  const defaultSeq = currentInfo?.state
    ? opKind === OP_KIND.PAY || opKind === OP_KIND.VOID
      ? currentInfo.state.ordinarySeq
      : opKind === OP_KIND.ROTATE
        ? currentInfo.state.controlSeq
        : opKind === OP_KIND.START_RECOVERY
          ? currentInfo.state.recoverySeq
          : currentInfo.pending?.startSeq ?? 0n
    : 0n;
  const sequence = val('pqSeqIn') ? BigInt(val('pqSeqIn')) : defaultSeq;
  const retryGuard = evaluateRetryGuardrail({
    journal: loadPqJournal(vault),
    opKind,
    sequence,
    onchainOrdinarySeq: currentInfo?.state?.ordinarySeq ?? null,
    finalizedTimestamp: currentInfo?.evidence?.finalizedTimestamp ?? null,
    explicitLink: Boolean(val('pqSeqIn')),
  });
  if (!retryGuard.allowed) {
    throw new Error(retryGuard.reason);
  }
  const span =
    opKind === OP_KIND.PAY || opKind === OP_KIND.VOID
      ? BigInt(TIMING.ORDINARY_DEFAULT_WINDOW_SEC)
      : BigInt(TIMING.MGMT_DEFAULT_WINDOW_SEC);

  const blockTs = currentInfo?.evidence?.blockTimestamp;
  const baseTs = Number.isFinite(blockTs) && blockTs > 0 ? blockTs : Math.max(0, now - 30);

  const op = {
    opKind,
    chainId: ETHEREUM_L1_CHAIN_ID,
    vault,
    profileId: FIRST_RELEASE_PROFILE_ID,
    keyEpoch,
    sequence,
    validFrom: BigInt(baseTs),
    validUntil: BigInt(baseTs) + span,
  };

  if (opKind === OP_KIND.PAY) {
    op.legs = readPayLegs();
  } else if (opKind === OP_KIND.ROTATE) {
    op.changeMask = Number($('pqChangeMask').value);
    op.newDailyPk = normalizeBytes32(val('pqNewDailyIn'));
    op.newRecoveryPk = normalizeBytes32(val('pqNewRecoveryIn'));
  } else if (opKind === OP_KIND.START_RECOVERY) {
    op.newDailyPk = normalizeBytes32(val('pqNewDailyIn'));
    op.newRecoveryPk = normalizeBytes32(val('pqNewRecoveryIn'));
  } else if (opKind === OP_KIND.CANCEL_RECOVERY) {
    op.pendingId = normalizeBytes32(val('pqPendingIdIn'));
  }

  const opBytes = encodeOperation(op);
  const opHex = bytesToHex(opBytes);
  const operationId = computeOperationId(opBytes);
  const intent = { version: PROTOCOL_VERSION, operationId, opHex, createdAt: now };
  const possession = buildPossessionMessages(op, opBytes);

  lastDraft = { kind, intent, possession };
  if ($('pqDraftOut')) $('pqDraftOut').value = JSON.stringify({ intent, possessionMessages: possession }, null, 2);
  if ($('pqDraftBox')) $('pqDraftBox').hidden = false;
  if ($('pqSignedIn')) $('pqSignedIn').value = '';
  setFieldErr(['pqToIn', 'pqAmtIn', 'pqLegsIn'], 'pqLegsErr', '');
  upsertPqJournalEntry(vault, {
    id: operationId,
    kind: OP_KIND_NAME[opKind],
    status: 'draft',
    sequence: Number(sequence),
    validUntil: Number(op.validUntil),
  });
  renderJournal(vault);
  syncStepButtons();
  const linkNote =
    retryGuard.mode === 'linked_void' || retryGuard.mode === 'linked_replace'
      ? ` (Linked to ordinarySeq ${sequence})`
      : retryGuard.mode === 'wait_satisfied'
        ? ' (Prior op finalized-expired)'
        : '';
  ctx.setStatus(`Drafted ${OP_KIND_NAME[opKind]} (${shortHex(operationId, 10, 4)})${linkNote}. Sign with desktop signer or offline file.`, 'ok');
}

async function sendToLocalSigner() {
  if (!lastDraft) throw new Error('Draft a transaction first.');
  if (!validateSignerUrlField()) {
    setSetupOpen(true);
    throw new Error('Enter a valid localhost signer URL (e.g. http://127.0.0.1:47919).');
  }
  const url = val('pqSignerUrl') || DEFAULT_SIGNER_URL;
  const bearerToken = val('pqSignerToken');
  if (!bearerToken) {
    setSetupOpen(true);
    $('pqSignerToken')?.focus?.();
    throw new Error('Enter the desktop signer token in Vault & signer settings.');
  }
  savePqPrefs({ signerUrl: url });
  ctx.setStatus('Connecting to desktop signer…', 'wait');
  const draft = lastDraft;
  const health = await pingSignerDaemon(url, { bearerToken });
  if (!health.ok) {
    if (health.status === 401) {
      setSetupOpen(true);
      throw new Error('Desktop signer rejected token (401 Unauthorized). Check the session token printed by blacksmith-signer daemon.');
    }
    if (health.status === 403) {
      throw new Error('Desktop signer rejected this browser origin (403 Forbidden). Start blacksmith-signer daemon with --origin matching this page.');
    }
    if (health.reason === 'timeout') {
      throw new Error(`Desktop signer timed out at ${url}. Check that blacksmith-signer daemon is running or use Offline file signing.`);
    }
    throw new Error(`Desktop signer not reachable at ${url} (${health.status || 'network'}). Start blacksmith-signer daemon or use Offline file signing.`);
  }
  ctx.setStatus('Waiting for desktop signer approval…', 'wait');
  if (lastDraft !== draft) throw new Error('Draft changed. Review and sign again.');
  const res = await handoffToSignerDaemon(url, draft.intent, { bearerToken });
  if (lastDraft !== draft) throw new Error('Draft changed while signing. Review and sign again.');
  if ($('pqSignedIn')) $('pqSignedIn').value = serializeSignedEnvelope(res);
  upsertPqJournalEntry(res.decoded.vault, {
    id: res.operationId,
    kind: OP_KIND_NAME[res.decoded.opKind],
    status: 'approved',
  });
  renderJournal(res.decoded.vault);
  syncStepButtons();
  ctx.setStatus('Signed envelope verified. Ready to simulate & send.', 'ok');
}

async function ensureVerifiedEvidence(vaultAddr) {
  if (vaultAddr) {
    const info = await inspectAndPersist(vaultAddr);
    if (!info.deployed) {
      throw new Error(`PQVault ${vaultAddr} is not deployed on Ethereum L1.`);
    }
    if (info.evidence.state !== EVIDENCE_STATE.VERIFIED) {
      throw new Error(`Refused: chain evidence is ${info.evidence.state}. Refresh to Verified L1 first.`);
    }
    return info.evidence;
  }
  await ensureExclusiveReady();
  const prefs = loadPqPrefs();
  const [chainHex, latestBlock, finalizedBlock, genesisBlock] = await Promise.all([
    rpcCall('eth_chainId', []),
    rpcCall('eth_getBlockByNumber', ['latest', false]).catch(() => null),
    rpcCall('eth_getBlockByNumber', ['finalized', false]).catch(() => null),
    rpcCall('eth_getBlockByNumber', ['0x0', false]).catch(() => null),
  ]);
  const corrobCallers = corroborationCallers();
  const corroborationFinalized = corrobCallers.length
    ? await Promise.all(
        corrobCallers.map(async (fn) => {
          try {
            const [fin, gen] = await Promise.all([
              fn('eth_getBlockByNumber', ['finalized', false]),
              fn('eth_getBlockByNumber', ['0x0', false]).catch(() => null),
            ]);
            if (!fin || typeof fin !== 'object') return { error: 'finalized block unavailable' };
            return { number: fin.number, hash: fin.hash, genesisHash: gen?.hash || null };
          } catch (e) {
            return { error: e?.message || 'rpc failed' };
          }
        })
      )
    : [];
  const consensusCheckpoint = prefs.beaconUrl ? await fetchFinalizedCheckpoint(prefs.beaconUrl) : null;
  let checkpointBlock = null;
  if (consensusCheckpoint) {
    const cpHex = '0x' + BigInt(consensusCheckpoint.blockNumber).toString(16);
    if (latestBlock?.number !== cpHex && finalizedBlock?.number !== cpHex) {
      checkpointBlock = await rpcCall('eth_getBlockByNumber', [cpHex, false]).catch(() => null);
    }
  }
  const ev = evaluateChainEvidence({
    chainId: chainHex,
    latestBlock,
    finalizedBlock,
    genesisHash: genesisBlock?.hash || null,
    expectedCodeHash: prefs.expectedCodeHash || FIRST_RELEASE_VAULT_CODE_HASH,
    corroborationFinalized,
    priorFinalized: prefs.priorFinalized || null,
    consensusCheckpoint,
    checkpointBlock,
    exclusiveRpc: ctx.isExclusiveRpc(),
  });
  if (ev.state !== EVIDENCE_STATE.VERIFIED) {
    throw new Error(`Refused: chain evidence is ${ev.state}. Refresh to Verified L1 first.`);
  }
  return ev;
}

async function submitOuterTx(to, calldata, opKindForCap, journalMeta) {
  if (ctx.getChainId() !== 1) throw new Error('Switch to Ethereum L1 before submitting.');
  const eoa = ctx.getEoa();
  const provider = ctx.getProvider();
  if (!eoa || !provider) throw new Error('Connect an outer-payer wallet first.');

  await ensureExclusiveReady();
  const targetVault = journalMeta && journalMeta.vault ? journalMeta.vault : null;
  const signedInput = val('pqSignedIn');
  ctx.setStatus('Verifying Ethereum L1 chain evidence…', 'wait');
  const evidence = await ensureVerifiedEvidence(targetVault);
  const pin = { blockHash: evidence.blockHash, requireCanonical: true };
  ctx.setStatus('Simulating PQ transaction before wallet prompt…', 'wait');
  await rpcCall('eth_call', [{ from: eoa, to, data: calldata }, pin]);
  const estHex = await rpcCall('eth_estimateGas', [{ from: eoa, to, data: calldata }, pin]);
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
  if (ctx.getChainId() !== 1 || ctx.getEoa() !== eoa || signedInput !== val('pqSignedIn') ||
      (targetVault && currentInfo?.evidence !== evidence)) {
    throw new Error('Wallet, vault or envelope changed. Verify again before submitting.');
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
  setSignStep(`Submitted · ${shortHex(txHash, 10, 4)}`);
  ctx.setStatus(`Submitted outer tx ${shortHex(txHash, 10, 4)}`, 'ok');
  return txHash;
}

async function waitForReceiptAndRefresh(vault, txHash, journalMeta) {
  const start = Date.now();
  while (Date.now() - start < 90_000) {
    if (ctx.getChainId() !== 1) return;
    const rcpt = await rpcCall('eth_getTransactionReceipt', [txHash]).catch(() => null);
    if (rcpt) {
      if (journalMeta && journalMeta.vault && journalMeta.id) {
        upsertPqJournalEntry(journalMeta.vault, {
          ...journalMeta,
          status: rcpt.status === '0x1' ? 'confirmed' : 'reverted',
          txHash,
        });
        renderJournal(journalMeta.vault);
      }
      await inspectAndPersist(vault).catch(() => {});
      return;
    }
    await new Promise((r) => setTimeout(r, Date.now() - start < 5000 ? 300 : 2000));
  }
}

async function submitSignedEnvelope() {
  const env = parseSignedEnvelopeText($('pqSignedIn').value);
  if (val('pqVaultIn') && normalizeAddress(val('pqVaultIn')) !== env.decoded.vault) {
    throw new Error('Signed envelope is for a different vault. Verify its address first.');
  }
  const retryGuard = evaluateRetryGuardrail({
    journal: loadPqJournal(env.decoded.vault),
    opKind: env.decoded.opKind,
    sequence: env.decoded.sequence,
    onchainOrdinarySeq: currentInfo?.state?.ordinarySeq ?? null,
    finalizedTimestamp: currentInfo?.evidence?.finalizedTimestamp ?? null,
    explicitLink: true,
  });
  if (!retryGuard.allowed) {
    throw new Error(retryGuard.reason);
  }
  const { method, calldata } = encodeEnvelopeCall(env);
  const meta = {
    vault: env.decoded.vault,
    id: env.operationId,
    kind: `PQVault.${method}`,
    sequence: Number(env.decoded.sequence),
    validUntil: Number(env.decoded.validUntil),
  };
  const txHash = await submitOuterTx(env.decoded.vault, calldata, env.decoded.opKind, meta);
  lastDraft = null;
  if ($('pqDraftBox')) $('pqDraftBox').hidden = true;
  if ($('pqDraftOut')) $('pqDraftOut').value = '';
  if ($('pqSignedIn')) $('pqSignedIn').value = '';
  syncStepButtons();
  setSignStep(`Submitted · ${shortHex(txHash, 10, 4)}`);
  waitForReceiptAndRefresh(env.decoded.vault, txHash, meta).catch(() => {});
}

async function submitPermissionlessRecovery(mode) {
  const vault = normalizeAddress(val('pqVaultIn'));
  const pid = normalizeBytes32(val('pqPendingIdIn'));
  const calldata = mode === 'finalize' ? encodeFinalizeRecoveryCall(pid) : encodeExpireRecoveryCall(pid);
  const meta = {
    vault,
    id: `${mode}-${pid.slice(0, 14)}`,
    kind: mode === 'finalize' ? 'finalizeRecovery' : 'expireRecovery',
  };
  const txHash = await submitOuterTx(vault, calldata, OP_KIND.PAY, meta);
  waitForReceiptAndRefresh(vault, txHash, meta).catch(() => {});
}

function descriptor() {
  const factory = normalizeAddress(val('pqFactoryIn'));
  const daily = normalizeBytes32(val('pqDeployDailyIn'));
  const recovery = normalizeBytes32(val('pqDeployRecoveryIn'));
  const salt = normalizeBytes32(val('pqDeploySaltIn'));
  return { factory, daily, recovery, salt, vault: localVault(factory, daily, recovery, salt) };
}

function independentReaders() {
  if (!$('pqIndependent')?.checked) throw new Error('Allow independent Ethereum checks in the deployment section first.');
  return ['https://ethereum-rpc.publicnode.com', 'https://ethereum.drpc.org'].map(url =>
    (method, params) => jrpcAt(url, method, params));
}

async function predictNewVault() {
  const predicted = descriptor().vault;
  const out = $('pqDeployPredict');
  if (out) {
    out.hidden = false;
    out.textContent = `Predicted CREATE2 vault address: ${predicted}`;
  }
  return predicted;
}

async function deployNewVault() {
  const factory = normalizeAddress(val('pqFactoryIn'));
  savePqPrefs({ factory });
  const dailyPk = normalizeBytes32(val('pqDeployDailyIn'));
  const recoveryPk = normalizeBytes32(val('pqDeployRecoveryIn'));
  const salt = normalizeBytes32(val('pqDeploySaltIn'));
  const predicted = descriptor().vault;
  await confirmDestination(independentReaders(), factory);
  if (descriptor().vault !== predicted) throw new Error('Deployment details changed. Check the address again.');
  const calldata = encodeCreateVaultCall(dailyPk, recoveryPk, salt);
  const txHash = await submitOuterTx(factory, calldata, null, null);
  if (predicted && $('pqVaultIn')) {
    $('pqVaultIn').value = predicted;
    savePqPrefs({ vault: predicted });
    waitForReceiptAndRefresh(predicted, txHash, null).catch(() => {});
  }
}

async function planMigration() {
  if (ctx.getChainId() !== 1) throw new Error('Legacy V1 migration requires Ethereum L1.');
  const eoa = ctx.getEoa();
  if (!eoa) throw new Error('Connect your V1 owner wallet first.');
  if (!currentInfo || !currentInfo.deployed) throw new Error('Verify a deployed Ethereum L1 PQ Vault first.');

  lastMigPlan = null;
  const inspected = currentInfo;
  const keys = descriptor();
  const checkDestination = () => {
    if (inspected !== currentInfo || inspected.evidence.customDeployment || inspected.vault !== keys.vault || descriptor().vault !== keys.vault ||
        normalizeAddress(val('pqVaultIn')) !== keys.vault || eoa !== ctx.getEoa() || ctx.getChainId() !== 1 ||
        inspected.state?.dailyPk !== keys.daily || inspected.state?.recoveryPk !== keys.recovery ||
        !$('pqMigRecReady')?.checked || !$('pqIndependent')?.checked) {
      throw new Error('Confirm the offline descriptor, keys and local vault address before migration.');
    }
  };
  checkDestination();
  await confirmDestination(independentReaders(), keys.vault, keys);
  checkDestination();
  ctx.setStatus('Planning V1 Kernel → PQ Vault migration…', 'wait');
  await ensureExclusiveReady();
  const legacy = await readAccount(eoa);
  const block = await rpcCall('eth_getBlockByNumber', ['latest', false]);
  const fees = feesFromBlock(block || {});
  const batch = opGas(2);
  const batchPrefundWei = requiredPrefund(batch.callGasLimit, batch.verificationGasLimit, batch.preVerificationGas, fees.maxFeePerGas);
  const g = opGas(1);
  const prefund = requiredPrefund(g.callGasLimit, g.verificationGasLimit, g.preVerificationGas, fees.maxFeePerGas);
  const testEth = $('pqMigTest').checked ? parseAmt('0.001', 18) : 0n;
  const existing = loadMigrationJournal(1, legacy.picked.aa, currentInfo.vault);
  if (existing && existing.steps) {
    let changed = false;
    for (const st of Object.values(existing.steps)) {
      if (st && st.status === 'submitted' && st.txHash) {
        const rcpt = await rpcCall('eth_getTransactionReceipt', [st.txHash]).catch(() => null);
        if (rcpt && (rcpt.status === '0x1' || rcpt.status === '0x0')) {
          st.status = migrationStatus(st, legacy.picked.aa, rcpt);
          changed = true;
        }
      }
    }
    if (changed) saveMigrationJournal(1, legacy.picked.aa, currentInfo.vault, existing);
  }

  checkDestination();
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
    destDailyPk: currentInfo.state?.dailyPk,
    destRecoveryPk: currentInfo.state?.recoveryPk,
    destBalanceWei: currentInfo.balanceWei,
    recoveryReadinessConfirmed: $('pqMigRecReady') ? Boolean($('pqMigRecReady').checked) : true,
    baseFeePerGas: fees.maxFeePerGas,
    prefundWei: prefund,
    batchPrefundWei,
    testTransferWei: testEth,
    existingJournal: existing,
  });
  lastMigPlan = { ...plan, checkDestination, keys, owner: eoa, maxFee: fees.maxFeePerGas };
  renderMigrationPlan(plan);
  ctx.setStatus(plan.ok ? 'Migration plan ready.' : plan.reason || 'Migration unavailable.', plan.ok ? 'ok' : 'err');
}

function renderMigrationPlan(plan) {
  const box = $('pqMigOut');
  const runBtn = $('pqMigRun');
  const resetBtn = $('pqMigReset');
  if (!plan || !plan.ok) {
    box.innerHTML = `<p class="err">${esc(plan?.reason || 'Migration plan unavailable.')}</p>`;
    runBtn.disabled = true;
    runBtn.textContent = 'Execute next step';
    if (resetBtn) resetBtn.disabled = true;
    return;
  }

  const waiting = plan.nextStep && plan.nextStep.status === 'submitted';
  const nextMsg = plan.complete
    ? 'All migration steps are confirmed on Ethereum L1.'
    : plan.nothingSpendable
      ? 'No spendable ETH or EntryPoint deposit remains after V1 prefund.'
      : waiting
        ? `Awaiting L1 confirmation for "${plan.nextStep.label}". Click Plan migration after mining to reconcile.`
        : `Next step: ${plan.nextStep.label}`;

  const stepsHtml = plan.steps.length
    ? `<ol class="pq-steps">${plan.steps
        .map(
          (s, i) =>
            `<li class="pq-jrow"><span><strong>${i + 1}.</strong> ${esc(s.label)} · <span class="mono">${esc(fmtAmt(BigInt(s.amountWei), 18))} ETH</span></span><span class="pq-acts"><span class="badge quiet pq-st" data-state="${esc(s.status)}">${esc(s.status)}</span>${s.txHash ? txLink(s.txHash) : ''}</span></li>`
        )
        .join('')}</ol>`
    : '';

  box.innerHTML = [
    `<p><strong>Legacy Kernel ${esc(plan.kernelVersion)}</strong> (${plan.canBatch ? 'batch-capable' : '0.2.1 single-leg'}) <span class="mono">${esc(short(plan.legacyAa))}</span> → <span class="mono">${esc(short(plan.destVault))}</span></p>`,
    `<p class="muted">Legacy ETH: <span class="mono">${esc(fmtAmt(BigInt(plan.legacyEthWei), 18))} ETH</span> · EntryPoint Deposit: <span class="mono">${esc(fmtAmt(BigInt(plan.legacyDepositWei), 18))} ETH</span></p>`,
    `<p>${esc(nextMsg)}</p>`,
    stepsHtml,
    ...plan.caveats.map((c) => `<p class="muted pq-p">${esc(c)}</p>`),
  ].join('');

  runBtn.disabled = !plan.nextStep || waiting;
  runBtn.textContent = waiting
    ? 'Awaiting confirmation…'
    : plan.nextStep
      ? `Execute: ${plan.nextStep.label}`
      : 'Migration complete';
  if (resetBtn) {
    const j = loadMigrationJournal(1, plan.legacyAa, plan.destVault);
    resetBtn.disabled = !(j && j.steps && Object.keys(j.steps).length > 0);
  }
}

async function executeNextMigrationStep() {
  if (!lastMigPlan || !lastMigPlan.ok || !lastMigPlan.nextStep) return;
  const plan = lastMigPlan;
  const step = plan.nextStep;
  if (step.status === 'submitted') return;
  const eoa = ctx.getEoa();
  const provider = ctx.getProvider();
  if (!eoa || !provider) throw new Error('Connect wallet first.');

  function checkPlan() {
    plan.checkDestination();
    if (plan !== lastMigPlan || plan.owner !== ctx.getEoa() || ctx.getChainId() !== 1 ||
        currentInfo?.vault !== plan.destVault || currentInfo?.evidence?.state !== EVIDENCE_STATE.VERIFIED) {
      throw new Error('Account, chain or vault changed. Plan migration again.');
    }
  }
  checkPlan();
  ctx.setStatus(`Preparing V1 UserOp for ${step.label}…`, 'wait');
  await ensureExclusiveReady();
  const [nonceHex, block] = await Promise.all([
    rpcCall('eth_call', [{ to: ENTRY_POINT, data: encodeGetNonce(plan.legacyAa) }, 'latest']),
    rpcCall('eth_getBlockByNumber', ['latest', false]),
  ]);
  const fees = feesFromBlock(block || {});
  if (fees.maxFeePerGas > plan.maxFee) throw new Error('Gas fees increased. Plan migration again.');
  const gas = opGas(step.kind === 'batch' ? 2 : 1);
  const op = {
    sender: plan.legacyAa,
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

  const innerErr = await executionRevert(plan.legacyAa, op.callData);
  if (innerErr != null) throw new Error(`Migration step simulation reverted: ${innerErr}`);

  const localHash = hashUserOp(op, 1);
  const nodeHash = await rpcCall('eth_call', [{ to: ENTRY_POINT, data: encodeGetUserOpHash(op) }, 'latest']);
  if (String(nodeHash).toLowerCase() !== localHash.toLowerCase()) {
    throw new Error('EntryPoint getUserOpHash disagreed with local hash — refusing to sign.');
  }

  checkPlan();
  await confirmDestination(independentReaders(), plan.destVault, plan.keys);
  checkPlan();
  const sig = await provider.request({ method: 'personal_sign', params: [localHash, eoa] });
  op.signature = packSudoSignature(sig);
  const handleData = encodeHandleOps(op, eoa);
  const outerGas = outerHandleOpsGas(gas);
  checkPlan();
  const txHash = await provider.request({
    method: 'eth_sendTransaction',
    params: [{ from: eoa, to: ENTRY_POINT, data: handleData, gas: hex(outerGas) }],
  });

  const journal = loadMigrationJournal(1, plan.legacyAa, plan.destVault) || { steps: {} };
  journal.steps[step.id] = { status: 'submitted', txHash, userOpHash: localHash, updatedAt: Math.floor(Date.now() / 1000) };
  saveMigrationJournal(1, plan.legacyAa, plan.destVault, journal);
  ctx.setStatus(`Migration step submitted (${shortHex(txHash, 10, 4)}). Click Plan migration after confirmation to reconcile.`, 'ok');
  if (lastMigPlan === plan) {
    step.status = 'submitted';
    await planMigration();
  }
}

export function initPqUi(api) {
  ctx = api;
  const prefs = loadPqPrefs();
  if ($('pqVaultIn')) $('pqVaultIn').value = prefs.vault || '';
  if ($('pqFactoryIn')) $('pqFactoryIn').value = prefs.factory || FIRST_RELEASE_FACTORY_ADDRESS;
  if ($('pqCodeHashIn')) $('pqCodeHashIn').value = prefs.expectedCodeHash || '';
  if ($('pqBeaconIn')) $('pqBeaconIn').value = prefs.beaconUrl || '';
  if ($('pqSignerUrl')) $('pqSignerUrl').value = prefs.signerUrl || DEFAULT_SIGNER_URL;

  if ($('pqOpKind')) {
    $('pqOpKind').onchange = () => {
      toggleSecurityFields();
      invalidateDraft();
    };
  }
  toggleSecurityFields();
  setBatchMode(false);
  syncStepButtons();

  $('panel-pq').addEventListener('click', (e) => {
    const b = e.target.closest('[data-fold]');
    if (!b) return;
    const panel = $(b.getAttribute('aria-controls'));
    if (!panel) return;
    const open = panel.hidden;
    panel.hidden = !open;
    b.setAttribute('aria-expanded', String(open));
  });

  if ($('pqReceiveToggle')) {
    $('pqReceiveToggle').onclick = () => {
      const verified = ctx.getChainId() === 1 && currentInfo?.deployed && currentInfo?.evidence?.state === EVIDENCE_STATE.VERIFIED;
      if (!verified) {
        setReceiveOpen(false);
        return;
      }
      setReceiveOpen($('pqReceiveBox')?.hidden);
    };
  }

  if ($('pqBatchToggle')) {
    $('pqBatchToggle').onclick = () => {
      setBatchMode(!batchMode);
      invalidateDraft();
    };
  }

  $('pqVaultIn').onkeydown = (e) => {
    if (e.key === 'Enter') {
      e.preventDefault();
      $('pqInspectBtn').click();
    }
  };
  $('pqVaultIn').onblur = validateVaultField;
  $('pqVaultIn').oninput = () => {
    if (!val('pqVaultIn') || isAddress(val('pqVaultIn'))) setFieldErr('pqVaultIn', 'pqVaultErr', '');
    invalidateEvidence();
    invalidateDraft();
  };
  $('pqCodeHashIn').onblur = validateCodeHashField;
  $('pqCodeHashIn').oninput = () => {
    if (!val('pqCodeHashIn') || /^0x[0-9a-fA-F]{64}$/.test(val('pqCodeHashIn'))) {
      setFieldErr('pqCodeHashIn', 'pqCodeHashErr', '');
    }
    invalidateEvidence();
  };
  if ($('pqBeaconIn')) {
    $('pqBeaconIn').onblur = validateBeaconUrlField;
    $('pqBeaconIn').oninput = () => {
      if (!val('pqBeaconIn')) setFieldErr('pqBeaconIn', 'pqBeaconErr', '');
      else validateBeaconUrlField();
      invalidateEvidence();
    };
  }
  if ($('pqToIn')) $('pqToIn').onblur = validateSinglePayFields;
  if ($('pqAmtIn')) $('pqAmtIn').onblur = validateSinglePayFields;
  if ($('pqLegsIn')) $('pqLegsIn').onblur = validateLegsField;
  $('pqSignerUrl').onblur = validateSignerUrlField;
  $('pqSignerUrl').oninput = () => {
    if (!val('pqSignerUrl')) setFieldErr('pqSignerUrl', 'pqSignerUrlErr', '');
    else {
      try {
        normalizeLocalSignerUrl(val('pqSignerUrl'));
        setFieldErr('pqSignerUrl', 'pqSignerUrlErr', '');
      } catch {}
    }
  };
  for (const id of ['pqToIn', 'pqAmtIn', 'pqLegsIn', 'pqChangeMask', 'pqNewDailyIn', 'pqNewRecoveryIn', 'pqPendingIdIn', 'pqEpochIn', 'pqSeqIn']) {
    const el = $(id);
    if (el) el.addEventListener('input', invalidateDraft);
  }
  $('pqCopyVault').onclick = () => {
    if (currentInfo && ctx.copyOut) ctx.copyOut(currentInfo.vault, $('pqVaultShort'), $('pqCopyVault'));
  };
  if ($('pqCopyReceive')) {
    $('pqCopyReceive').onclick = () => {
      if (currentInfo && ctx.copyOut) ctx.copyOut(currentInfo.vault, $('pqReceiveAddr'), $('pqCopyReceive'));
    };
  }
  $('pqSignedIn').oninput = syncStepButtons;

  bindAsync('pqInspectBtn', inspectVault, 'Inspect failed.');
  bindAsync('pqRefreshBtn', inspectVault, 'Refresh failed.');
  $('pqDraftBtn').onclick = () => {
    try {
      draftRequest('PAY');
    } catch (e) {
      validateLegsField();
      ctx.setStatus((e && e.message) || 'Draft failed.', 'err');
    }
  };
  if ($('pqSecDraftBtn')) {
    $('pqSecDraftBtn').onclick = () => {
      try {
        draftRequest($('pqOpKind').value);
      } catch (e) {
        ctx.setStatus((e && e.message) || 'Draft failed.', 'err');
      }
    };
  }
  bindAsync('pqHandoffBtn', sendToLocalSigner, 'Signer handoff failed.');
  $('pqExportBtn').onclick = () => {
    if (!lastDraft) {
      ctx.setStatus('Draft a transaction before exporting.', 'err');
      return;
    }
    downloadJsonFile(lastDraft.intent, 'blacksmith-bkvlt001.bkv-intent.json');
    setSignStep('Step 2 of 3 · Exported for offline signer');
    ctx.setStatus('Exported unsigned intent JSON for offline signer.', 'ok');
  };
  $('pqImportFile').onchange = async (e) => {
    const file = e.target.files && e.target.files[0];
    if (!file) return;
    try {
      const env = parseSignedEnvelopeText(await file.text());
      $('pqSignedIn').value = serializeSignedEnvelope(env);
      syncStepButtons();
      ctx.setStatus(`Loaded SignedEnvelope ${shortHex(env.operationId, 10, 4)}`, 'ok');
    } catch (err) {
      ctx.setStatus((err && err.message) || 'Invalid signed envelope file.', 'err');
    }
    e.target.value = '';
  };

  bindAsync('pqSubmitBtn', submitSignedEnvelope, 'Submit failed.');
  bindAsync('pqFinalizeBtn', () => submitPermissionlessRecovery('finalize'), 'Finalize failed.');
  bindAsync('pqExpireBtn', () => submitPermissionlessRecovery('expire'), 'Expire failed.');
  if ($('pqPredictBtn')) bindAsync('pqPredictBtn', predictNewVault, 'Address prediction failed.');
  for (const id of ['pqFactoryIn', 'pqDeployDailyIn', 'pqDeployRecoveryIn', 'pqDeploySaltIn']) {
    const el = $(id);
    if (el) {
      el.addEventListener('change', () => {
        if (
          isAddress(val('pqFactoryIn')) &&
          /^0x[0-9a-fA-F]{64}$/.test(val('pqDeployDailyIn')) &&
          /^0x[0-9a-fA-F]{64}$/.test(val('pqDeployRecoveryIn')) &&
          /^0x[0-9a-fA-F]{64}$/.test(val('pqDeploySaltIn'))
        ) {
          predictNewVault().catch(() => {});
        }
      });
    }
  }
  bindAsync('pqDeployBtn', deployNewVault, 'Deploy failed.');
  for (const id of ['pqMigTest', 'pqMigRecReady']) {
    $(id)?.addEventListener('change', () => {
      lastMigPlan = null;
      $('pqMigRun').disabled = true;
    });
  }
  bindAsync('pqMigPlanBtn', planMigration, 'Migration plan failed.');
  bindAsync('pqMigRun', executeNextMigrationStep, 'Migration step failed.');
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
  if ($('pqBaseWarn')) $('pqBaseWarn').hidden = ctx.getChainId() === 1;
  if (ctx.getChainId() !== 1) {
    inspectGen++;
    renderVaultInfo(null);
    return;
  }
  const v = val('pqVaultIn');
  if (v && isAddress(v)) {
    inspectVault().catch((e) => ctx.setStatus((e && e.message) || 'Inspect failed.', 'err'));
  }
}
