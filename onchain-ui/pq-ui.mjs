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
import { executionRevert, jrpc } from './rpc.mjs';
import { $, esc, fmtAmt, hex, short, word } from './util.mjs';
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

const EVIDENCE_COPY = {
  [EVIDENCE_STATE.VERIFIED]:
    'Block-pinned Ethereum L1 finality confirmed. Safe to receive native ETH and submit PQ operations.',
  [EVIDENCE_STATE.DEGRADED]:
    'Chain evidence is stale or uncorroborated. Set a Custom RPC or Alchemy key in the header, then Inspect again.',
  [EVIDENCE_STATE.DISPUTED]:
    'Chain evidence failed safety checks. Do not fund or sign until network, code hash, and finality match Ethereum L1.',
  [EVIDENCE_STATE.RECONCILING]:
    'Chain state is reconciling after a recent change. Wait a moment and Inspect again.',
  Unchecked:
    'Enter an Ethereum L1 PQVault address and click Inspect to verify finality and key fingerprints.',
};

let ctx = null;
let currentInfo = null;
let lastDraft = null;
let lastEnvelope = null;
let lastMigPlan = null;

const val = (id) => ($((id))?.value || '').trim();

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
  const label = state || 'Unchecked';
  const el = $('pqEvBadge');
  if (el) {
    el.textContent = label;
    el.dataset.state = label.toLowerCase();
  }
  const note = $('pqEvExplain');
  if (note) {
    const base = EVIDENCE_COPY[label] || EVIDENCE_COPY.Unchecked;
    note.textContent = reasons.length ? `${base} ${reasons.join(' ')}` : base;
  }
}

function serializeSignedEnvelope(env) {
  return JSON.stringify(
    {
      version: env.version,
      operationId: env.operationId,
      opHex: env.opHex,
      signatures: env.signatures,
    },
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
  $('pqBaseWarn').hidden = chainId === 1;
  setBadge(
    info ? info.evidence.state : chainId === 1 ? 'Unchecked' : EVIDENCE_STATE.DISPUTED,
    info ? info.evidence.reasons : []
  );

  const out = $('pqStateOut');
  const dl = $('pqStatusGrid');
  const links = $('pqVaultLinks');
  const recBox = $('pqReceiveBox');
  const claim = $('pqClaim');
  const recWrap = $('pqRecBox');

  if (!info) {
    out.hidden = false;
    out.textContent =
      chainId === 1
        ? 'No vault inspected yet. Enter a deployed Ethereum L1 PQVault address above or deploy one below.'
        : 'Switch the header network to Ethereum to inspect or use a PQVault.';
    dl.hidden = true;
    links.hidden = true;
    recBox.hidden = true;
    claim.hidden = true;
    recWrap.hidden = true;
    return;
  }

  links.hidden = false;
  $('pqVaultShort').textContent = short(info.vault);
  $('pqVaultShort').title = info.vault;
  const open = $('pqOpenVault');
  open.href = `https://etherscan.io/address/${info.vault}`;
  open.removeAttribute('aria-disabled');
  open.tabIndex = 0;

  if (info.deployed && info.state) {
    const item = (k, v, cls = 'mono', title = '') =>
      `<div><dt>${k}</dt><dd class="${cls}"${title ? ` title="${esc(title)}"` : ''}>${esc(v)}</dd></div>`;
    out.hidden = true;
    dl.hidden = false;
    dl.innerHTML = [
      item('Balance', `${fmtAmt(info.balanceWei, 18)} ETH`, 'mono pq-bal'),
      item('Checkpoint', `blk ${info.evidence.blockNumber ?? '-'} · fin ${info.evidence.finalizedNumber ?? '-'}`),
      item('Daily key fp', shortHex(info.state.dailyPkFingerprint, 12, 6), 'mono', info.state.dailyPkFingerprint),
      item('Recovery key fp', shortHex(info.state.recoveryPkFingerprint, 12, 6), 'mono', info.state.recoveryPkFingerprint),
      item(
        'Epoch & seq',
        `ep ${info.state.epoch} · ord ${info.state.ordinarySeq} · ctrl ${info.state.controlSeq} · rec ${info.state.recoverySeq}`
      ),
      item('Verifier & profile', `${short(info.verifier)} · ${shortHex(info.profileId, 10, 4)}`, 'mono', `${info.verifier} / ${info.profileId}`),
    ].join('');

    if (info.state.recoveryActive && info.pending) {
      recWrap.hidden = false;
      $('pqRecMeta').textContent =
        `Pending ID ${shortHex(info.pending.pendingId)} · Eligible ${fmtUtc(info.pending.eligibleAt)} · Expires ${fmtUtc(info.pending.expiresAt)}`;
      $('pqPendingIdIn').value = info.pending.pendingId;
    } else {
      recWrap.hidden = true;
    }

    const verified = chainId === 1 && info.evidence.state === EVIDENCE_STATE.VERIFIED;
    claim.hidden = !verified;
    recBox.hidden = !verified;
    if (verified) $('pqReceiveAddr').textContent = info.vault;
  } else {
    dl.hidden = true;
    claim.hidden = true;
    recBox.hidden = true;
    recWrap.hidden = true;
    out.hidden = false;
    out.textContent = `Address ${short(info.vault)} has no deployed PQVault code on Ethereum L1. Do not send funds before deploying and verifying finality.`;
  }
  renderJournal(info.vault);
}

async function inspectVault() {
  if (ctx.getChainId() !== 1) {
    renderVaultInfo(null);
    ctx.setStatus('PQ Protected Accounts are Ethereum L1 (chain 1) only. Switch network to Ethereum.', 'err');
    return;
  }
  const rawVault = val('pqVaultIn');
  if (!isAddress(rawVault)) {
    ctx.setStatus('Enter a valid PQVault address (0x + 40 hex).', 'err');
    return;
  }
  const prefs = savePqPrefs({
    vault: rawVault,
    expectedCodeHash: val('pqCodeHashIn'),
  });
  ctx.setStatus('Inspecting PQVault at pinned L1 block…', 'wait');
  await ensureExclusiveReady();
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
  ctx.setStatus(
    `PQVault inspected (${info.evidence.state}).`,
    info.evidence.state === EVIDENCE_STATE.VERIFIED ? 'ok' : 'err'
  );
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
  const vault = normalizeAddress(val('pqVaultIn'));
  const now = Math.floor(Date.now() / 1000);

  if (kind === 'SETUP') {
    const bytes = encodeSetupChallenge({
      chainId: ETHEREUM_L1_CHAIN_ID,
      factory: normalizeAddress(val('pqFactoryIn')),
      profileId: FIRST_RELEASE_PROFILE_ID,
      vault,
      dailyPk: normalizeBytes32(val('pqNewDailyIn')),
      recoveryPk: normalizeBytes32(val('pqNewRecoveryIn')),
      challenge: normalizeBytes32(val('pqChallengeIn')),
      role: Number($('pqSetupRole').value),
    });
    const out = { kind: 'BKVSE001', role: Number($('pqSetupRole').value), messageHex: bytesToHex(bytes) };
    lastDraft = { kind: 'BKVSE001', payload: out };
    $('pqDraftOut').value = JSON.stringify(out, null, 2);
    $('pqDraftBox').hidden = false;
    $('pqExportBtn').disabled = false;
    setSignStep('Step 2 of 3 · Sign setup challenge');
    ctx.setStatus('Drafted BKVSE001 setup challenge (never accepted onchain).', 'ok');
    return;
  }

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
    if (!rawLegs.length) throw new Error('Enter 1–8 PAY legs as "0xRecipient, amountETH" (one per line).');
    op.legs = rawLegs.map((line, i) => {
      const parts = line.split(/[,\s]+/).filter(Boolean);
      if (parts.length < 2) throw new Error(`Leg ${i + 1}: expected "0xRecipient, amountETH".`);
      return { recipient: normalizeAddress(parts[0]), amount: parseAmt(parts[1], 18) };
    });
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
  $('pqDraftBox').hidden = false;
  $('pqExportBtn').disabled = false;
  upsertPqJournalEntry(vault, { id: operationId, kind: OP_KIND_NAME[opKind], status: 'draft' });
  renderJournal(vault);
  setSignStep('Step 2 of 3 · Sign via daemon or offline file');
  ctx.setStatus(`Drafted ${OP_KIND_NAME[opKind]} (${shortHex(operationId, 10, 4)}). Hand off to local signer.`, 'ok');
}

async function sendToLocalSigner() {
  if (!lastDraft) throw new Error('Draft a request first.');
  const url = val('pqSignerUrl') || DEFAULT_SIGNER_URL;
  const bearerToken = val('pqSignerToken');
  if (!bearerToken) {
    throw new Error('Enter the session Bearer token printed by blacksmith-signer daemon.');
  }
  savePqPrefs({ signerUrl: url });
  ctx.setStatus('Connecting to localhost signer daemon…', 'wait');
  const health = await pingSignerDaemon(url, { bearerToken });
  if (!health.ok) {
    throw new Error(`Local signer daemon not reachable or unauthorized at ${url} (${health.status || 'network'}).`);
  }
  ctx.setStatus('Waiting for local signer approval…', 'wait');
  const res = await handoffToSignerDaemon(
    url,
    lastDraft.kind === 'BKVLT001' ? lastDraft.intent : lastDraft.payload,
    { kind: lastDraft.kind, bearerToken }
  );
  if (lastDraft.kind === 'BKVLT001') {
    lastEnvelope = res;
    $('pqSignedIn').value = serializeSignedEnvelope(res);
    upsertPqJournalEntry(res.decoded.vault, {
      id: res.operationId,
      kind: OP_KIND_NAME[res.decoded.opKind],
      status: 'approved',
    });
    renderJournal(res.decoded.vault);
    setSignStep('Step 3 of 3 · SignedEnvelope ready to submit');
    ctx.setStatus('Received verified SignedEnvelope from local signer. Ready to submit.', 'ok');
  } else {
    $('pqSignedIn').value = JSON.stringify(res, null, 2);
    setSignStep('Setup signature received');
    ctx.setStatus('Received setup signature from local signer.', 'ok');
  }
}

async function ensureVerifiedEvidence(vaultAddr) {
  await ensureExclusiveReady();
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

  await ensureExclusiveReady();
  const targetVault = journalMeta && journalMeta.vault ? journalMeta.vault : null;
  if (
    !currentInfo ||
    (targetVault && currentInfo.vault !== targetVault) ||
    currentInfo.evidence.state !== EVIDENCE_STATE.VERIFIED
  ) {
    ctx.setStatus('Verifying Ethereum L1 chain evidence…', 'wait');
    await ensureVerifiedEvidence(targetVault);
  }

  ctx.setStatus('Simulating PQ transaction before wallet prompt…', 'wait');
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
  setSignStep(`Submitted · ${shortHex(txHash, 10, 4)}`);
  ctx.setStatus(`Submitted outer tx ${shortHex(txHash, 10, 4)}`, 'ok');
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
  const vault = normalizeAddress(val('pqVaultIn'));
  const pid = normalizeBytes32(val('pqPendingIdIn'));
  const calldata = mode === 'finalize' ? encodeFinalizeRecoveryCall(pid) : encodeExpireRecoveryCall(pid);
  await submitOuterTx(vault, calldata, OP_KIND.PAY, {
    vault,
    id: `${mode}-${pid.slice(0, 14)}`,
    kind: mode === 'finalize' ? 'finalizeRecovery' : 'expireRecovery',
  });
}

async function deployNewVault() {
  const factory = normalizeAddress(val('pqFactoryIn'));
  savePqPrefs({ factory });
  const calldata = encodeCreateVaultCall(
    normalizeBytes32(val('pqDeployDailyIn')),
    normalizeBytes32(val('pqDeployRecoveryIn')),
    normalizeBytes32(val('pqDeploySaltIn'))
  );
  await submitOuterTx(factory, calldata, null, null);
}

async function planMigration() {
  if (ctx.getChainId() !== 1) throw new Error('Legacy V1 migration requires Ethereum L1 (chain 1).');
  const eoa = ctx.getEoa();
  if (!eoa) throw new Error('Connect your V1 owner wallet first.');
  if (!currentInfo || !currentInfo.deployed) throw new Error('Inspect a deployed Ethereum L1 PQVault first.');

  ctx.setStatus('Planning V1 Kernel → PQVault migration…', 'wait');
  await ensureExclusiveReady();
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
  ctx.setStatus(plan.ok ? 'Migration plan ready.' : plan.reason || 'Migration unavailable.', plan.ok ? 'ok' : 'err');
}

function renderMigrationPlan(plan) {
  const box = $('pqMigOut');
  const runBtn = $('pqMigRun');
  if (!plan || !plan.ok) {
    box.innerHTML = `<p class="err">${esc(plan?.reason || 'Migration plan unavailable.')}</p>`;
    runBtn.disabled = true;
    runBtn.textContent = 'Execute next step';
    return;
  }

  const waiting = plan.nextStep && plan.nextStep.status === 'submitted';
  const nextMsg = plan.complete
    ? 'All migration steps are confirmed on Ethereum L1.'
    : plan.nothingSpendable
      ? 'No spendable ETH or EntryPoint deposit remains after V1 prefund.'
      : waiting
        ? `Awaiting L1 confirmation for "${plan.nextStep.label}". Click Plan V1 Migration after mining to reconcile receipt.`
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
}

async function executeNextMigrationStep() {
  if (!lastMigPlan || !lastMigPlan.ok || !lastMigPlan.nextStep) return;
  const step = lastMigPlan.nextStep;
  if (step.status === 'submitted') return;
  const eoa = ctx.getEoa();
  const provider = ctx.getProvider();
  if (!eoa || !provider) throw new Error('Connect wallet first.');

  ctx.setStatus(`Preparing V1 UserOp for ${step.label}…`, 'wait');
  await ensureExclusiveReady();
  const [nonceHex, block] = await Promise.all([
    rpcCall('eth_call', [{ to: ENTRY_POINT, data: encodeGetNonce(lastMigPlan.legacyAa) }, 'latest']),
    rpcCall('eth_getBlockByNumber', ['latest', false]),
  ]);
  const fees = feesFromBlock(block || {});
  const gas = opGas(step.kind === 'batch' ? 2 : 1);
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
  ctx.setStatus(`Migration step submitted (${shortHex(txHash, 10, 4)}). Click Plan V1 Migration after confirmation to reconcile.`, 'ok');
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

  $('panel-pq').addEventListener('click', (e) => {
    const b = e.target.closest('[data-fold]');
    if (!b) return;
    const panel = $(b.getAttribute('aria-controls'));
    if (!panel) return;
    const open = panel.hidden;
    panel.hidden = !open;
    b.setAttribute('aria-expanded', String(open));
  });

  $('pqVaultIn').onkeydown = (e) => {
    if (e.key === 'Enter') {
      e.preventDefault();
      $('pqInspectBtn').click();
    }
  };
  $('pqCopyVault').onclick = () => {
    if (currentInfo && ctx.copyOut) {
      ctx.copyOut(currentInfo.vault, $('pqVaultShort'), $('pqCopyVault'));
    }
  };
  $('pqSignedIn').oninput = () => {
    setSignStep(val('pqSignedIn') ? 'Step 3 of 3 · SignedEnvelope ready to submit' : 'Step 2 of 3 · Sign via daemon or offline file');
  };

  bindAsync('pqInspectBtn', inspectVault, 'Inspect failed.');
  $('pqDraftBtn').onclick = () => {
    try {
      draftRequest();
    } catch (e) {
      ctx.setStatus((e && e.message) || 'Draft failed.', 'err');
    }
  };
  bindAsync('pqHandoffBtn', sendToLocalSigner, 'Signer handoff failed.');
  $('pqExportBtn').onclick = () => {
    if (!lastDraft) {
      ctx.setStatus('Draft a request before exporting.', 'err');
      return;
    }
    const payload = lastDraft.kind === 'BKVLT001' ? lastDraft.intent : lastDraft.payload;
    downloadJsonFile(payload, `blacksmith-${lastDraft.kind.toLowerCase()}.bkv-intent.json`);
    setSignStep('Step 2 of 3 · Exported for offline signer');
    ctx.setStatus('Exported unsigned intent JSON for offline signer.', 'ok');
  };
  $('pqImportFile').onchange = async (e) => {
    const file = e.target.files && e.target.files[0];
    if (!file) return;
    try {
      const env = parseSignedEnvelopeText(await file.text());
      lastEnvelope = env;
      $('pqSignedIn').value = serializeSignedEnvelope(env);
      setSignStep('Step 3 of 3 · SignedEnvelope ready to submit');
      ctx.setStatus(`Loaded SignedEnvelope ${shortHex(env.operationId, 10, 4)}`, 'ok');
    } catch (err) {
      ctx.setStatus((err && err.message) || 'Invalid signed envelope file.', 'err');
    }
    e.target.value = '';
  };

  bindAsync('pqSubmitBtn', submitSignedEnvelope, 'Submit failed.');
  bindAsync('pqFinalizeBtn', () => submitPermissionlessRecovery('finalize'), 'Finalize failed.');
  bindAsync('pqExpireBtn', () => submitPermissionlessRecovery('expire'), 'Expire failed.');
  bindAsync('pqDeployBtn', deployNewVault, 'Deploy failed.');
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
  $('pqBaseWarn').hidden = ctx.getChainId() === 1;
  if (ctx.getChainId() !== 1) {
    renderVaultInfo(null);
    return;
  }
  const v = val('pqVaultIn');
  if (v && isAddress(v)) {
    inspectVault().catch((e) => ctx.setStatus((e && e.message) || 'Inspect failed.', 'err'));
  }
}
