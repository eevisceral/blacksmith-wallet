/**
 * Standalone session-key inspection and on-chain revocation UI controller
 * for onchain-ui/sessions.html. Direct EOA EntryPoint.handleOps (no bundler).
 */
import {
  CHAINS,
  ENTRY_POINT,
  encodeGetNonce,
  encodeHandleOps,
  hashUserOp,
  isAddress,
  packSudoSignature,
  PLACEHOLDER_ECDSA,
} from './kernel.mjs';
import { readAccount } from './account.mjs';
import { call, chooseRpc, executionRevert, getRpcUrl, jrpc } from './rpc.mjs';
import { feesFromBlock, opGas, outerHandleOpsGas } from './gas.mjs';
import { $, esc, hex, short, word } from './util.mjs';
import {
  encodeSessionDisableUserOpCallData,
  loadTrackedSessions,
  readSessionStatus,
  saveTrackedSessions,
} from './sessions.mjs';

let eoa = '';
let aa = '';
let chainId = 1;
let busy = false;
let generation = 0;
let renderId = 0;

function resetConnection() {
  generation++;
  renderId++;
  aa = eoa = '';
  $('aa').textContent = '-';
  $('aa').title = '';
  $('connect').textContent = 'Connect wallet';
  $('sessList').replaceChildren();
  $('sessEmpty').hidden = false;
}

async function checkWallet(expected) {
  const [accounts, chain] = await Promise.all([
    window.ethereum.request({ method: 'eth_accounts' }),
    window.ethereum.request({ method: 'eth_chainId' }),
  ]);
  if (expected !== generation || accounts?.[0]?.toLowerCase() !== eoa.toLowerCase() || Number(chain) !== chainId) {
    throw new Error('Wallet account or network changed. Reconnect before revoking.');
  }
}

function setNote(msg, cls = '') {
  const n = $('note');
  if (!n) return;
  n.textContent = msg || '';
  n.className = cls;
}

function setErr(msg) {
  const el = $('sessErr');
  if (!el) return;
  el.textContent = msg || '';
  el.hidden = !msg;
}

async function renderList() {
  const current = ++renderId;
  const list = $('sessList');
  const empty = $('sessEmpty');
  if (!list || !empty) return;
  list.replaceChildren();
  if (!isAddress(aa)) {
    empty.hidden = false;
    return;
  }
  const tracked = loadTrackedSessions(chainId, aa);
  empty.hidden = tracked.length > 0;
  if (!tracked.length) return;
  const items = await Promise.all(
    tracked.map((sk) =>
      readSessionStatus(aa, sk, call).catch(() => ({
        session: sk,
        state: 'unavailable',
        canRevoke: false,
        expiryLabel: 'Read failed',
      })),
    ),
  );
  if (current !== renderId) return;
  for (const it of items) {
    const li = document.createElement('li');
    li.className = 'sess-row';
    const scope = it.unrestricted ? 'unrestricted' : 'scoped';
    const label =
      it.state === 'active'
        ? `Active · ${scope} · ${it.expiryLabel}`
        : it.state === 'scheduled'
          ? `Scheduled · ${scope} · starts ${new Date(it.validAfter * 1000).toUTCString()}`
        : it.state === 'expired'
          ? `Expired · ${it.expiryLabel}`
          : it.state === 'revoked'
            ? 'Revoked on-chain'
            : it.state === 'unavailable' ? 'Read failed. Try again.' : 'Not enabled';
    li.innerHTML =
      `<div class="sess-meta"><span class="mono" title="${esc(it.session)}">${esc(short(it.session))}</span>` +
      `<span class="sess-stat ${esc(it.state)}">${esc(label)}</span></div>` +
      `<div class="sess-acts">` +
      (it.canRevoke ? `<button type="button" class="badge quiet" data-sess-revoke="${esc(it.session)}">Revoke</button>` : '') +
      `<button type="button" class="badge quiet" data-sess-drop="${esc(it.session)}">Hide</button></div>`;
    list.appendChild(li);
  }
}

async function revokeOnChain(sessionKey) {
  if (busy || !eoa || !isAddress(aa) || !window.ethereum) return;
  busy = true;
  const expected = generation;
  try {
    await checkWallet(expected);
    setNote(`Preparing revocation for ${short(sessionKey)}…`);
    const callData = encodeSessionDisableUserOpCallData(sessionKey);
    const rev = await executionRevert(aa, callData);
    if (rev != null) throw new Error(`Session disable call would revert${rev ? ` (${rev})` : ''}.`);
    const [nonceHex, block] = await Promise.all([
      call(ENTRY_POINT, encodeGetNonce(aa)),
      jrpc(getRpcUrl(), 'eth_getBlockByNumber', ['latest', false]),
    ]);
    const fees = feesFromBlock(block);
    const op = {
      sender: aa,
      nonce: word(nonceHex),
      initCode: '0x',
      callData,
      ...opGas(1),
      ...fees,
      paymasterAndData: '0x',
      signature: packSudoSignature(PLACEHOLDER_ECDSA),
    };
    const uoh = hashUserOp({ ...op, signature: '0x' }, chainId);
    setNote('Sign the session revocation UserOp in your wallet…');
    await checkWallet(expected);
    const sig = await window.ethereum.request({ method: 'personal_sign', params: [uoh, eoa] });
    op.signature = packSudoSignature(sig);
    const data = encodeHandleOps(op, eoa);
    const gasEst = await jrpc(getRpcUrl(), 'eth_estimateGas', [{ from: eoa, to: ENTRY_POINT, data }]).catch(() => '0x0');
    const gas = outerHandleOpsGas(op, gasEst);
    setNote('Confirm EntryPoint.handleOps transaction in your wallet…');
    await checkWallet(expected);
    const txHash = await window.ethereum.request({
      method: 'eth_sendTransaction',
      params: [{ from: eoa, to: ENTRY_POINT, data, gas: hex(gas) }],
    });
    setNote(`Revocation submitted (${short(txHash)}).`, 'ok');
    await renderList();
  } catch (e) {
    setNote((e && e.message) || 'Revocation failed.', 'err');
  } finally {
    busy = false;
  }
}

async function connectWallet() {
  if (busy) return;
  resetConnection();
  if (!window.ethereum) {
    setNote('No injected browser wallet found.', 'err');
    return;
  }
  busy = true;
  try {
    const accounts = await window.ethereum.request({ method: 'eth_requestAccounts' });
    const expected = generation;
    eoa = (accounts && accounts[0]) || '';
    if (!isAddress(eoa)) return;
    const cidHex = await window.ethereum.request({ method: 'eth_chainId' });
    const cid = Number(cidHex);
    if (!CHAINS[cid]) throw new Error('Switch to Ethereum or Base and reconnect.');
    chainId = cid;
    await chooseRpc(chainId, undefined, CHAINS[chainId].rpcs);
    const info = await readAccount(eoa);
    await checkWallet(expected);
    aa = info.picked.aa || '';
    $('aa').textContent = aa ? short(aa) : 'No Kernel';
    $('aa').title = aa;
    $('connect').textContent = short(eoa);
    setNote(info.picked.deployed ? 'Connected.' : 'Kernel not yet deployed on this chain.');
    await renderList();
  } catch (e) {
    resetConnection();
    setNote((e && e.message) || 'Connection failed.', 'err');
  } finally {
    busy = false;
  }
}

if (typeof document !== 'undefined') {
  for (const event of ['accountsChanged', 'chainChanged', 'disconnect']) {
    window.ethereum?.on?.(event, () => {
      resetConnection();
      setNote('Wallet changed. Connect again to refresh session keys.');
    });
  }
  if ($('connect')) $('connect').onclick = () => connectWallet();
  if ($('sessIn')) $('sessIn').oninput = () => setErr('');
  if ($('sessCheck')) {
    $('sessCheck').onclick = async () => {
      const raw = ($('sessIn').value || '').trim();
      if (!isAddress(raw)) {
        setErr('Enter a valid 0x session key address.');
        return;
      }
      if (!isAddress(aa)) {
        setErr('Connect the owner wallet first.');
        return;
      }
      setErr('');
      const sk = raw.toLowerCase();
      const cur = loadTrackedSessions(chainId, aa);
      if (!cur.includes(sk)) saveTrackedSessions(chainId, aa, [sk, ...cur]);
      $('sessIn').value = '';
      await renderList();
    };
  }
  if ($('sessList')) {
    $('sessList').onclick = async (e) => {
      const rev = e.target.closest('[data-sess-revoke]');
      if (rev) {
        await revokeOnChain(rev.getAttribute('data-sess-revoke'));
        return;
      }
      const drop = e.target.closest('[data-sess-drop]');
      if (drop) {
        const sk = drop.getAttribute('data-sess-drop');
        saveTrackedSessions(
          chainId,
          aa,
          loadTrackedSessions(chainId, aa).filter((a) => a !== sk),
        );
        await renderList();
      }
    };
  }
}
