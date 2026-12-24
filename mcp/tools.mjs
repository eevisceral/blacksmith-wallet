import { existsSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { generateSafetyAttestation, verifySafetyAttestation } from './attestation.mjs';
import {
  ENTRY_POINT,
  KERNEL_FACTORY,
  ACCOUNT_FACTORY,
  KERNEL_IMPL,
  ZERO_ADDR,
  EXECUTE_SEL,
  EXECUTE_BATCH_SEL,
  encodeExecute,
  encodeExecuteBatch,
  encodeTransfer,
  encodeWithdrawTo,
  encodeBalanceOf,
  encodeGetNonce,
  hashUserOp,
  encodeHandleOps,
  encodeCreateAccount,
  encodeFactoryCreate,
  encodeIsAllowedImplementation,
  packSudoSignature,
  ECDSA_VALIDATOR,
  SESSION_KEY_VALIDATOR,
  kernelEip712Version,
  kernelEnableModes,
  requiredPrefund,
  nativeOutValue,
  epOutValue,
  missingPrefund,
  parseAmt,
  classifyHandleOpsRevert,
  isAddress,
  logTopicAddr,
  parseUserOpEventData,
  parseWithdrawnData,
  parseReceivedData,
  PLACEHOLDER_ECDSA,
} from '../onchain-ui/kernel.mjs';
import {
  chooseRpc,
  setRpcUrl,
  getRpcUrl,
  getRpcAlts,
  rpcHasDeepLogs,
  jrpc,
  call,
  decodeStr,
  walkTransfersIn,
  scanAccountLogs,
  scanRangeLogs,
  pruneFloor,
  addrRequiredLogsMsg,
  unservedLogsMsg,
  TOK_WALK_PUBLIC,
  TOK_WALK_CUSTOM,
  LOGS_LOOKBACK,
  LOGS_RANGE_MAX,
  executionRevert,
} from '../onchain-ui/rpc.mjs';
import { destError, is7702 } from '../onchain-ui/dest.mjs';
import { eq, hex, word, fmtAmt, short } from '../onchain-ui/util.mjs';
import { alchKey, alchPortfolio, alchTransfers, fmtUsd } from '../onchain-ui/alchemy.mjs';
import { CHAINS, alchRpc, gatewayUrl, normChain } from '../onchain-ui/chains.mjs';
import { decodeCallData as decodeCallDataInner } from './tools-decode.mjs';
import { executeFreezeAll } from './freeze-all.mjs';
import {
  exportOtlpJson,
  getMetricsSnapshot,
  readTelemetry,
  startSpan,
} from './telemetry.mjs';
import {
  keystoreStatus,
  keystoreUnlock,
  keystoreLock,
  keystorePath,
  requireUnlockedOwner,
  unlockedOwner,
  withPasswordFile,
  relayerStatus,
  relayerUnlock,
  relayerLock,
} from './keystore.mjs';
import { sessionStatus, sessionCreate, sessionUnlock, sessionLock, sessionRevokeLocal, unlockedSession, withUnlockedSession, reconcileSessions } from './session.mjs';
import { signUserOp, submitUserOp, opJson as signedOpJson, attachEnableSignature, encodeSessionDisableCall, purgeSignedForSession } from './aa-sign.mjs';
import { loadPolicy, policyStatus } from './policy.mjs';
import { parsePaymasterAndData, validatePaymasterPolicy } from './paymaster.mjs';
import { getRevocationEpoch, listTombstones } from './tombstone.mjs';
import {
  listDelegations,
  mintDelegationToken,
  revokeDelegation,
  saveDelegation,
  verifyDelegationChain,
} from './delegation.mjs';
import { shouldUseSignerd, signerdCall } from './daemon/client.mjs';
import { enforceProfile, resolveProfile, toolsForProfile } from './profiles.mjs';
import { formatStateDiffSummary, simulateStateDiff } from './simulate.mjs';
import { bindIntent, sanitizeRevertReason, sanitizeSymbol } from './taint.mjs';
import { buildWysiwysSummary } from './wysiwys.mjs';
import { abortPlan, createPlan, getPlan, listPlans, runPlan } from './plan-dag.mjs';
import {
  ACCOUNT_VERSIONS,
  detectAdapterFromCallData,
  detectAdapterFromUserOp,
  getAdapter,
} from './adapters/index.mjs';
import { readAccount, newAccountsWait } from '../onchain-ui/account.mjs';
import { feesFromBlock, opGas } from '../onchain-ui/gas.mjs';
import { VERSION_HOST } from '../onchain-ui/host-pin.mjs';
import { PQ_TOOLS, createPqHandlers } from './pq-tools.mjs';

export { gatewayUrl, VERSION_HOST, normChain };
export const WALLET_URL = gatewayUrl(1);
/** This Kernel's ECDSA validator reverts a bad signature as AA23, not AA24. simulateText treats both as reaching the signature check. */
const DUMMY65 = PLACEHOLDER_ECDSA;
const SIG_SUDO = '00000000';

const stripHex = (h) =>
  String(h || '')
    .replace(/^0x/i, '')
    .toLowerCase();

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

function optInt(v, label) {
  if (v == null) return null;
  const n = Number(v);
  if (!Number.isFinite(n) || n < 0) throw new Error(`${label} must be a non-negative number.`);
  return Math.floor(n);
}

/* rpc.mjs keeps one active URL set per process, so chain work serializes through this
 * queue; chosen sessions are cached per chain+custom-RPC and re-probed after a failure. */
const sessions = new Map();
let chainQ = Promise.resolve();

async function withChain(chain, a, fn) {
  const pasted = typeof (a && a.rpc) === 'string' && a.rpc.trim() ? a.rpc.trim() : '';
  const via = pasted || alchRpc(alchKey((a && a.alchemy) || process.env.ALCHEMY_API_KEY || ''), chain);
  const key = chain + '|' + via;
  const run = chainQ.catch(() => {}).then(async () => {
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
  });
  chainQ = run.catch(() => {});
  return run;
}

async function resolveOnChain(eoa) {
  const r = await readAccount(eoa);
  return {
    picked: r.picked,
    impl: r.impl,
    execOk: r.execOk,
    batch: r.batch,
    factoryOnChain: r.factoryOnChain,
    legacyAddr: r.legacyAddr,
    ourAddr: r.ourAddr,
    eth: r.eth,
    deposit: r.deposit,
  };
}

async function accountArg(a) {
  const direct = String(a.account || '').trim();
  if (direct) return { aa: needAddress(direct, 'account'), note: '' };
  const eoa = needAddress(a.eoa, 'owner EOA (or pass account)');
  const r = await resolveOnChain(eoa);
  if (!r.picked.aa) {
    throw new Error(`${newAccountsWait('this chain')} This owner has no live or funded older account here.`);
  }
  const note = r.picked.deployed
    ? ''
    : ' — no code on this chain yet (create it in the wallet); the address can still hold funds';
  return { aa: r.picked.aa, note };
}

async function tokenMeta(addr) {
  const [sym, decRaw] = await Promise.all([
    call(addr, '0x95d89b41').then(decodeStr).catch(() => ''),
    call(addr, '0x313ce567').then(word).catch(() => 18n),
  ]);
  const d = Number(decRaw);
  return { symbol: sanitizeSymbol(sym, short(addr)), decimals: d >= 0 && d <= 36 ? d : 18 };
}

async function createText(r, eoa, chain) {
  const name = CHAINS[chain].name;
  if (r.picked.rescue) {
    const allowed = word(await call(KERNEL_FACTORY, encodeIsAllowedImplementation(KERNEL_IMPL))) !== 0n;
    const lines = [
      `No code at ${r.picked.aa} on ${name} yet, but that legacy address already holds ETH or a deposit — rescue path.`,
      '',
      'Create is a plain EOA transaction (not a UserOp):',
      `- to ${KERNEL_FACTORY} (legacy factory)`,
      `- data ${encodeCreateAccount(eoa)}`,
    ];
    if (!allowed) {
      lines.push('- the older factory no longer allows this implementation. Funds already at this address need that factory. Stop here.');
    }
    lines.push('', `Or open ${gatewayUrl(chain)} — Connect and it offers the older-account create.`);
    return lines.join('\n');
  }
  if (!r.factoryOnChain) return newAccountsWait(name);
  return [
    `No Kernel on ${name} yet for ${eoa}. Predicted index-0 account: ${r.picked.aa} (this page's factory).`,
    '',
    'Create is a plain EOA transaction (not a UserOp):',
    `- to ${ACCOUNT_FACTORY} (permissionless factory)`,
    `- data ${encodeFactoryCreate(eoa)}`,
    '',
    `Or open ${gatewayUrl(chain)} — Connect → Create Kernel.`,
  ].join('\n');
}

async function resolveAccount(a) {
  const adapter = getAdapter(a.account_version);
  if (adapter.id === 'erc7579-v07') {
    const target = a.account ? needAddress(a.account, 'account') : needAddress(a.eoa, 'owner EOA (or pass account)');
    const chain = normChain(a.chain);
    return withChain(chain, a, async () => {
      const r = await adapter.resolveAccount(target, { account: target });
      const name = CHAINS[chain].name;
      return [
        `ERC-7579 / Kernel v3 account on ${name} (chain ${chain}), EntryPoint v0.7 (${adapter.entryPoint}):`,
        '',
        `**${r.account}** — ${r.deployed ? 'live' : 'not deployed yet'}.`,
        `- deployed: ${r.deployed ? 'yes' : 'no'} · nonce ${r.nonce} (EntryPoint v0.7 key 0) · ETH ${fmtAmt(r.eth, 18, 'ETH', Infinity)} · EntryPoint v0.7 deposit ${fmtAmt(r.deposit, 18, 'ETH', Infinity)}`,
        `- adapter: ${adapter.id} (single + batch execute, ERC-7579 modules: Validator / Executor / Fallback / Hook)`,
      ].join('\n');
    });
  }
  const eoa = needAddress(a.eoa, 'owner EOA');
  const chain = normChain(a.chain);
  return withChain(chain, a, async () => {
    const r = await resolveOnChain(eoa);
    const name = CHAINS[chain].name;
    if (!r.picked.aa) {
      return `${newAccountsWait(name)} ${eoa} has no live or funded older account on this chain.`;
    }
    const lines = [`Kernel account for ${eoa} on ${name} (chain ${chain}), index 0:`, ''];
    const where = r.picked.source === 'ours' ? "this page's factory" : 'legacy factory';
    lines.push(
      `**${r.picked.aa}** — ${r.picked.deployed ? 'live' : 'not deployed yet'} (${where}${r.picked.rescue ? ', rescue' : ''}).`,
    );
    if (r.picked.deployed) {
      const ver = kernelEip712Version(r.impl);
      const implNote = !r.execOk
        ? 'NOT a 0.2.x implementation this wallet sends with — do not send'
        : `Kernel ${ver} — execute${r.batch ? ' + executeBatch' : ' only, one call per UserOp'}`;
      lines.push(`- implementation ${r.impl || 'unknown'} — ${implNote}`);
      const nonceHex = await call(ENTRY_POINT, encodeGetNonce(r.picked.aa));
      lines.push(
        `- deployed: yes · nonce ${word(nonceHex)} (EntryPoint key 0) · ETH ${fmtAmt(r.eth, 18, 'ETH', Infinity)} · EntryPoint deposit ${fmtAmt(r.deposit, 18, 'ETH', Infinity)}`,
      );
      lines.push(
        `- validators: ECDSA sudo ${ECDSA_VALIDATOR} (owner EOA signs) · session keys ${SESSION_KEY_VALIDATOR} (enabled per key; MCP session tool)`,
      );
    } else {
      lines.push(await createText(r, eoa, chain));
    }
    if (r.picked.altAa) {
      lines.push(
        `- other live account: ${r.picked.altAa} (${r.picked.altSource === 'ours' ? "this page's factory" : 'legacy factory'}) — named, not switched`,
      );
    }
    if (r.picked.legacyStranded) {
      lines.push(
        `- stranded: the legacy address ${r.legacyAddr} holds ETH or a deposit with no code — create it there (the wallet offers this) to use those funds`,
      );
    }
    lines.push(
      '',
      `Reads are free. Creation is a plain owner-EOA factory transaction. Sends sign here (owner keystore / session keys, policy-gated) via sign_userop + submit_userop, or in the browser wallet: ${gatewayUrl(chain)}`,
    );
    return lines.join('\n');
  });
}

async function getBalances(a) {
  const chain = normChain(a.chain);
  return withChain(chain, a, async () => {
    const { aa, note } = await accountArg(a);
    const [ethHex, depHex] = await Promise.all([
      jrpc(getRpcUrl(), 'eth_getBalance', [aa, 'latest']),
      call(ENTRY_POINT, encodeBalanceOf(aa)),
    ]);
    const lines = [
      `${aa} on ${CHAINS[chain].name}${note}`,
      `- ETH: ${fmtAmt(word(ethHex), 18, 'ETH', Infinity)} (${word(ethHex)} wei)`,
      `- EntryPoint deposit: ${fmtAmt(word(depHex), 18, 'ETH', Infinity)} (${word(depHex)} wei)`,
    ];
    const pasted = Array.isArray(a.tokens) && a.tokens.length ? a.tokens.map((t) => needAddress(t, 'token')) : null;
    const list = pasted || CHAINS[chain].majors;
    const rows = await Promise.all(
      list.map(async (t) => {
        let bal;
        try {
          bal = word(await call(t, encodeBalanceOf(aa)));
        } catch {
          return pasted ? { t, err: true } : null;
        }
        if (bal === 0n && !pasted) return null;
        const m = await tokenMeta(t);
        return { t, bal, m };
      }),
    );
    for (const r of rows) {
      if (!r) continue;
      if (r.err) {
        lines.push(`- ${r.t}: unreadable (not an ERC-20?)`);
        continue;
      }
      lines.push(`- ${fmtAmt(r.bal, r.m.decimals, r.m.symbol, Infinity)} — ${r.t} (${r.bal} base units)`);
    }
    if (!pasted) lines.push('', 'Only nonzero pinned majors shown. Pass tokens: [0x…] to read specific contracts.');
    return lines.join('\n');
  });
}

async function listTokens(a) {
  const chain = normChain(a.chain);
  return withChain(chain, a, async (s) => {
    const { aa, note } = await accountArg(a);
    const pasted = (Array.isArray(a.tokens) ? a.tokens : []).map((t) => needAddress(t, 'token').toLowerCase());
    if (/alchemy\.com/.test(getRpcUrl()) && alchKey(getRpcUrl())) {
      try {
        const { rows, native } = await alchPortfolio(alchKey(getRpcUrl()), chain, aa);
        const extra = [];
        for (const t of pasted) {
          if (rows.some((r) => r.address === t)) continue;
          try {
            extra.push({ address: t, bal: word(await call(t, encodeBalanceOf(aa))), m: await tokenMeta(t) });
          } catch {
            extra.push({ address: t, err: true });
          }
        }
        const lines = [`Tokens held by ${aa} on ${CHAINS[chain].name}${note} (Alchemy Portfolio)`];
        if (native.usd) lines.push(`- ETH mark ${fmtUsd(native.usd)}`);
        const show = a.dust === false ? rows : rows.filter((t) => t.usd == null || t.usd >= 1);
        if (!show.length && !extra.length) lines.push('No tokens in this Kernel yet.');
        for (const r of show) {
          const val = r.usd != null ? ` · ${fmtUsd(r.usd)}` : ' · unpriced';
          const sym = sanitizeSymbol(r.symbol, short(r.address));
          lines.push(`- ${fmtAmt(r.bal, r.decimals, sym, Infinity)}${val} — ${r.address}`);
        }
        for (const r of extra) {
          if (r.err) lines.push(`- ${r.address}: unreadable`);
          else lines.push(`- ${fmtAmt(r.bal, r.m.decimals, r.m.symbol, Infinity)} — ${r.address}`);
        }
        return lines.join('\n');
      } catch {
      }
    }
    const probe = [...new Set([...CHAINS[chain].majors.map((x) => x.toLowerCase()), ...pasted])];
    const found = new Map();
    await Promise.all(
      probe.map(async (t) => {
        try {
          const bal = word(await call(t, encodeBalanceOf(aa)));
          if (bal > 0n || pasted.includes(t)) found.set(t, bal);
        } catch {}
      }),
    );
    const notes = [];
    let walkDone = false;
    if (a.walk) {
      const head = Number(await jrpc(getRpcUrl(), 'eth_blockNumber', []));
      const from = optInt(a.fromBlock, 'fromBlock') ?? 0;
      const b = s.custom ? TOK_WALK_CUSTOM : TOK_WALK_PUBLIC;
      const budget = { pages: b.pages, ms: b.ms, t0: Date.now(), used: 0 };
      let floor = head;
      try {
        const w = await walkTransfersIn(from, head, aa, {
          budget,
          descend: true,
          onPage: (_logs, lo) => {
            floor = Math.min(floor, lo);
          },
        });
        walkDone = w.done;
        const addrs = new Set(w.logs.map((l) => String(l.address).toLowerCase()));
        await Promise.all(
          [...addrs].map(async (t) => {
            if (found.has(t)) return;
            try {
              const bal = word(await call(t, encodeBalanceOf(aa)));
              if (bal > 0n) found.set(t, bal);
            } catch {
            }
          }),
        );
        if (!w.done) {
          notes.push(
            `Scanned back to block ${floor}. Older tokens may need a pasted contract address or a custom/archive RPC.`,
          );
        }
      } catch (e) {
        if (e && (e.unserved || pruneFloor(e.message))) {
          notes.push('Public nodes can’t serve this Kernel’s older blocks. Paste a token address, or set an archive Custom RPC.');
        } else {
          throw e;
        }
      }
    } else {
      notes.push('Majors probe at head only. Pass walk: true to page Transfer logs back toward account birth.');
    }
    const rows = await Promise.all(
      [...found.entries()].map(async ([t, bal]) => ({ t, bal, m: await tokenMeta(t) })),
    );
    rows.sort((x, y) => (x.bal > y.bal ? -1 : x.bal < y.bal ? 1 : 0));
    const lines = [`Tokens held by ${aa} on ${CHAINS[chain].name}${note}`];
    if (!rows.length) {
      lines.push(a.walk && walkDone ? 'No tokens in this Kernel yet.' : 'None of the pinned tokens have a balance.');
    }
    for (const r of rows) lines.push(`- ${fmtAmt(r.bal, r.m.decimals, r.m.symbol, Infinity)} — ${r.t}`);
    if (notes.length) lines.push('', ...notes);
    return lines.join('\n');
  });
}

function mergeActivity(pack, aa) {
  const byHash = new Map();
  const row = (hash, block) => {
    const k = String(hash).toLowerCase();
    let r = byHash.get(k);
    if (!r) {
      r = { hash, block: Number(block), ok: true, legs: [] };
      byHash.set(k, r);
    }
    r.block = Math.max(r.block, Number(block));
    return r;
  };
  for (const l of pack.ops || []) {
    if (!l.transactionHash) continue;
    const p = parseUserOpEventData(l.data);
    const r = row(l.transactionHash, l.blockNumber);
    if (p) {
      r.ok = p.ok;
      r.nonce = String(p.nonce);
      r.gas = p.gasCost;
    }
  }
  const xfer = (l, d) => {
    if ((l.topics || []).length !== 3 || !l.transactionHash) return;
    const peer = logTopicAddr(l.topics[d === 1 ? 1 : 2]);
    if (eq(peer, aa)) return;
    row(l.transactionHash, l.blockNumber).legs.push({
      d,
      k: String(l.address).toLowerCase(),
      amt: String(word(l.data)),
      p: eq(peer, ZERO_ADDR) ? '' : peer,
    });
  };
  for (const l of pack.ins || []) xfer(l, 1);
  for (const l of pack.outs || []) xfer(l, -1);
  for (const l of pack.wds || []) {
    const w = parseWithdrawnData(l.data);
    if (!w || !l.transactionHash) continue;
    row(l.transactionHash, l.blockNumber).legs.push({ d: -1, k: 'ep', amt: String(w.amount), p: w.to });
  }
  for (const l of pack.rcv || []) {
    const g = parseReceivedData(l.data);
    if (!g || !l.transactionHash || eq(g.from, aa)) continue;
    row(l.transactionHash, l.blockNumber).legs.push({ d: 1, k: 'eth', amt: String(g.amount), p: g.from });
  }
  return [...byHash.values()].sort((x, y) => y.block - x.block);
}

function rowTitle(legs, ok) {
  const failed = ok === false;
  if (!legs.length) return failed ? 'Failed send' : 'Send';
  const ins = legs.filter((x) => x.d === 1);
  const outs = legs.filter((x) => x.d === -1);
  const one = (xs) => (xs.length === 1 ? xs[0].sym : `${xs.length} assets`);
  if (ins.length && !outs.length) return failed ? 'Failed receive' : `Received ${one(ins)}`;
  if (outs.length && !ins.length) return failed ? 'Failed send' : `Sent ${one(outs)}`;
  return failed ? 'Failed send' : 'Send';
}

async function getActivity(a) {
  const chain = normChain(a.chain);
  return withChain(chain, a, async () => {
    const { aa, note } = await accountArg(a);
    const latest = Number(await jrpc(getRpcUrl(), 'eth_blockNumber', []));
    const limit = Math.min(Math.max(1, optInt(a.limit, 'limit') || 64), 256);
    if (/alchemy\.com/.test(getRpcUrl()) && alchKey(getRpcUrl()) && a.fromBlock == null && a.toBlock == null) {
      try {
        const legs = await alchTransfers(getRpcUrl(), aa);
        const by = new Map();
        for (const g of legs) {
          const k = String(g.hash).toLowerCase();
          const r = by.get(k) || { hash: g.hash, block: g.block, ok: true, legs: [] };
          r.block = Math.max(r.block, g.block);
          r.legs.push({ d: g.d, k: g.k, amt: g.amt, p: g.p, sym: g.sym, dec: g.dec });
          by.set(k, r);
        }
        const rows = [...by.values()].sort((x, y) => y.block - x.block).slice(0, limit);
        const lines = [`Activity for ${aa} on ${CHAINS[chain].name}${note} — Alchemy Transfers, transfer legs only, not UserOp success, newest first, ${rows.length} row${rows.length === 1 ? '' : 's'}`];
        for (const r of rows) {
          const amts = r.legs
            .map((x) => {
              const fallback = x.k === 'eth' ? 'ETH' : short(x.k);
              const sym = sanitizeSymbol(x.sym, fallback);
              return `${x.d === 1 ? '+' : '−'}${fmtAmt(BigInt(x.amt), x.dec, sym)}`;
            })
            .join(' · ');
          lines.push(`- block ${r.block} · ${rowTitle(r.legs, r.ok)}${amts ? ` (${amts})` : ''} · ${r.hash}`);
        }
        if (!rows.length) lines.push('No transfers.');
        return lines.join('\n');
      } catch {
      }
    }
    let pack;
    const notes = [];
    try {
      if (a.fromBlock != null || a.toBlock != null) {
        const from = optInt(a.fromBlock, 'fromBlock') ?? 0;
        const to = optInt(a.toBlock, 'toBlock') ?? latest;
        if (!(to >= from)) throw new Error('toBlock is before fromBlock.');
        if ((to - from) / (LOGS_RANGE_MAX + 1) > 200) {
          throw new Error('Range too wide for public RPC — narrow fromBlock/toBlock (about 2,000,000 blocks max).');
        }
        pack = await scanRangeLogs(from, to, aa);
      } else {
        pack = await scanAccountLogs(0, latest, aa);
        if (pack.clipped) {
          notes.push(`Showing the recent ~${LOGS_LOOKBACK}-block window. Pass fromBlock/toBlock for an explicit range.`);
        }
      }
    } catch (e) {
      const msg = (e && e.message) || '';
      const f = pruneFloor(msg);
      if (f) {
        throw new Error(
          `This node keeps history from ${f > 0 ? `block ${f}` : 'a recent cutoff'} — paste an archive RPC for older blocks.`,
        );
      }
      if (addrRequiredLogsMsg(msg) || unservedLogsMsg(msg)) {
        throw new Error('This node will not serve that log query. Set a Custom RPC that can.');
      }
      throw e;
    }
    if (pack.floor) notes.push(`This node keeps history from block ${pack.floor} — an archive RPC reaches older blocks.`);
    const rows = mergeActivity(pack, aa).slice(0, limit);
    const need = new Set();
    for (const r of rows) for (const x of r.legs) if (x.k.startsWith('0x')) need.add(x.k);
    const meta = new Map();
    await Promise.all(
      [...need].slice(0, 32).map(async (t) => {
        meta.set(t, await tokenMeta(t).catch(() => ({ symbol: short(t), decimals: 18 })));
      }),
    );
    const lines = [`Activity for ${aa} on ${CHAINS[chain].name}${note} — newest first, ${rows.length} row${rows.length === 1 ? '' : 's'}`];
    for (const r of rows) {
      const legs = r.legs.map((x) => {
        if (x.k === 'ep') return { ...x, sym: 'Deposit', dec: 18 };
        if (x.k === 'eth') return { ...x, sym: 'ETH', dec: 18 };
        const m = meta.get(x.k) || { symbol: short(x.k), decimals: 18 };
        return { ...x, sym: m.symbol, dec: m.decimals };
      });
      const amts = legs.map((x) => `${x.d === 1 ? '+' : '−'}${fmtAmt(BigInt(x.amt), x.dec, x.sym)}`).join(' · ');
      const p = (legs[0] || {}).p;
      const peer = p && legs.every((x) => eq(x.p, p)) ? ` ${legs[0].d === 1 ? 'from' : 'to'} ${short(p)}` : '';
      const gas = r.gas && r.gas !== 0n ? ` · gas ${fmtAmt(BigInt(r.gas), 18, 'ETH')}` : '';
      lines.push(`- block ${r.block} · ${rowTitle(legs, r.ok)}${amts ? ` (${amts})` : ''}${peer}${gas} · ${r.hash}`);
    }
    if (!rows.length) lines.push('No logs in this window.');
    lines.push('', 'Native ETH out and ETH in with calldata leave no log.');
    if (notes.length) lines.push(...notes);
    return lines.join('\n');
  });
}

export function normAssets(raw) {
  if (!Array.isArray(raw) || !raw.length) throw new Error('assets must list at least one { kind, amount }.');
  return raw.map((x, i) => {
    const k = String((x && x.kind) || '').toLowerCase();
    const kind =
      k === 'eth' || k === 'native'
        ? 'eth'
        : k === 'token' || k === 'erc20'
          ? 'token'
          : k === 'deposit' || k === 'ep' || k === 'prepaid'
            ? 'deposit'
            : '';
    if (!kind) throw new Error(`assets[${i}].kind must be eth, token, or deposit.`);
    const amount = String((x && x.amount) ?? '').trim();
    if (!amount) throw new Error(`assets[${i}].amount is required (decimal string, or 'max').`);
    const out = { kind, amount };
    if (kind === 'token') out.token = needAddress(x && x.token, `assets[${i}].token`);
    return out;
  });
}

export function normCalls(raw) {
  if (!Array.isArray(raw) || !raw.length) throw new Error('calls must list at least one { to, value, data }.');
  return raw.map((c, i) => {
    const to = needAddress(c && c.to, `calls[${i}].to`);
    const data = needHex((c && c.data) || '0x', `calls[${i}].data`);
    let value = 0n;
    const v = c && c.value;
    if (v != null && String(v).trim() !== '') {
      const s = String(v).trim();
      if (/^0x/i.test(s)) {
        try {
          value = BigInt(s);
        } catch {
          throw new Error(`calls[${i}].value must be decimal ETH or 0x hex wei.`);
        }
      } else {
        value = parseAmt(s, 18);
      }
      if (value < 0n) throw new Error(`calls[${i}].value must be zero or more.`);
    }
    return { to, value, data };
  });
}

export function planCalls(assets, ctx) {
  const { to, eth, dep, prefund, tokens } = ctx;
  const calls = [];
  const lines = [];
  let ethOut = 0n;
  let epOut = 0n;
  for (const x of assets) {
    if (x.kind === 'token') {
      const t = tokens.get(x.token.toLowerCase());
      if (!t) return { err: `no balance read for token ${x.token}.` };
      const amount = x.amount.toLowerCase() === 'max' ? t.bal : parseAmt(x.amount, t.decimals);
      if (amount <= 0n) return { err: `${t.symbol}: enter an amount above zero.` };
      if (amount > t.bal) {
        return { err: `${t.symbol}: ${x.amount} is more than the account holds (${fmtAmt(t.bal, t.decimals, t.symbol, Infinity)}).` };
      }
      calls.push({ to: x.token, value: 0n, data: encodeTransfer(to, amount) });
      lines.push(`- ${fmtAmt(amount, t.decimals, t.symbol, Infinity)} → ${to} (ERC-20 transfer on ${x.token})`);
      continue;
    }
    if (x.kind === 'eth') {
      const cap = nativeOutValue(eth, prefund, dep);
      const amount = x.amount.toLowerCase() === 'max' ? cap : parseAmt(x.amount, 18);
      if (amount <= 0n) return { err: 'ETH: nothing spendable once the prefund reserve comes out.' };
      if (amount > cap) {
        return { err: `ETH: ${x.amount} leaves no room for the prefund — spendable max is ${fmtAmt(cap, 18, 'ETH', Infinity)}.` };
      }
      ethOut += amount;
      calls.push({ to, value: amount, data: '0x' });
      lines.push(`- ${fmtAmt(amount, 18, 'ETH', Infinity)} → ${to} (native)`);
      continue;
    }
    const cap = epOutValue(dep, prefund);
    const amount = x.amount.toLowerCase() === 'max' ? cap : parseAmt(x.amount, 18);
    if (amount <= 0n) return { err: 'deposit: nothing withdrawable once the prefund reserve comes out.' };
    if (amount > cap) {
      return { err: `deposit: ${x.amount} exceeds deposit − prefund — max is ${fmtAmt(cap, 18, 'ETH', Infinity)}.` };
    }
    epOut += amount;
    calls.push({ to: ENTRY_POINT, value: 0n, data: encodeWithdrawTo(to, amount) });
    lines.push(`- ${fmtAmt(amount, 18, 'ETH', Infinity)} → ${to} (EntryPoint deposit withdrawTo)`);
  }
  return { calls, lines, ethOut, epOut };
}

const PREFUND_COPY = {
  prefund: 'the Kernel cannot cover the UserOp prefund (AA21 would revert on-chain). Add ETH to the Kernel or to its EntryPoint deposit, or send less.',
  eth: 'native ETH out leaves too little for the prefund — lower the ETH amount.',
  ep: 'deposit out exceeds deposit − prefund — lower the deposit amount.',
};

async function simulateText(op, eoa) {
  const revert = await executionRevert(op.sender, op.callData);
  if (revert != null) {
    const safeRevert = sanitizeRevertReason(revert);
    return `The Kernel call reverts${safeRevert ? ` (${safeRevert})` : ''}. handleOps would still include this UserOp and charge gas. Fix the call before signing.`;
  }
  try {
    await jrpc(getRpcUrl(), 'eth_call', [{ from: eoa, to: ENTRY_POINT, data: encodeHandleOps(op, eoa) }, 'latest']);
    return 'eth_call handleOps passed even with the placeholder signature — unexpected; check the validator before signing.';
  } catch (e) {
    const m = sanitizeRevertReason((e && e.message) || 'simulation failed');
    if (/AA25/i.test(m)) return 'AA25 — stale nonce. Re-read getNonce and rebuild the draft.';
    if (classifyHandleOpsRevert(m) === 'prefund') {
      return 'AA21 — the Kernel cannot cover the prefund. Add ETH to the Kernel or to its EntryPoint deposit, or send less.';
    }
    if (/AA23/i.test(m) || classifyHandleOpsRevert(m) === 'sig') {
      return 'eth_call handleOps reaches the signature check and stops there with the placeholder signature (AA23 on this Kernel — its ECDSA validator reverts a bad signature; other stacks return AA24). Nonce and validation passed — the draft is ready to sign.';
    }
    if (/execution reverted/i.test(m) && !/AA2\d/i.test(m)) {
      return 'The node reverted this eth_call and did not return a reason. A placeholder signature often looks like this. Sign, then dry-run, before treating it as a failed send.';
    }
    return 'simulation reverted: ' + m;
  }
}

function opJson(op) {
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
      signature: op.signature,
    },
    null,
    2,
  );
}

function packedOpJson(op) {
  return JSON.stringify(
    {
      sender: op.sender,
      nonce: hex(op.nonce),
      initCode: op.initCode,
      callData: op.callData,
      accountGasLimits: op.accountGasLimits,
      preVerificationGas: hex(op.preVerificationGas),
      gasFees: op.gasFees,
      paymasterAndData: op.paymasterAndData,
      signature: op.signature,
    },
    null,
    2,
  );
}

async function prepareUserOpV07(a, chain, adapter, assets, rawCalls) {
  const eoa = needAddress(a.eoa, 'owner EOA');
  const aa = needAddress(a.account || a.eoa, 'account');
  return withChain(chain, a, async () => {
    const name = CHAINS[chain].name;
    const nLegs = assets.length + rawCalls.length;
    const hasAssets = assets.length > 0;
    const to = hasAssets ? (a.to ? needAddress(a.to, 'destination') : eoa) : null;
    if (hasAssets) {
      const dErr = destError({ dest: to, aa });
      if (dErr) throw new Error(dErr);
    }
    const [nonceHex, block, ethHex, depHex] = await Promise.all([
      call(adapter.entryPoint, adapter.encodeGetNonce(aa)),
      jrpc(getRpcUrl(), 'eth_getBlockByNumber', ['latest', false]),
      jrpc(getRpcUrl(), 'eth_getBalance', [aa, 'latest']),
      call(adapter.entryPoint, adapter.encodeBalanceOf(aa)),
    ]);
    const fees = feesFromBlock(block);
    const gas = opGas(nLegs);
    const prefund = requiredPrefund(gas.callGasLimit, gas.verificationGasLimit, gas.preVerificationGas, fees.maxFeePerGas);
    const paymasterAndData = a.paymasterAndData != null ? needHex(a.paymasterAndData, 'paymasterAndData') : '0x';
    const pmParsed = parsePaymasterAndData(paymasterAndData);
    if (pmParsed.error) throw new Error(pmParsed.error);
    if (pmParsed.hasPaymaster) {
      const pol = loadPolicy();
      const pmCheck = validatePaymasterPolicy({ ...gas, ...fees, paymasterAndData }, pol, { prefund });
      if (!pmCheck.ok) throw new Error(pmCheck.error);
    }
    const effectivePrefund = pmParsed.hasPaymaster ? 0n : prefund;
    const eth = word(ethHex);
    const dep = word(depHex);
    const tokens = new Map();
    await Promise.all(
      assets
        .filter((x) => x.kind === 'token')
        .map(async (x) => {
          const key = x.token.toLowerCase();
          if (tokens.has(key)) return;
          const [m, balHex] = await Promise.all([tokenMeta(x.token), call(x.token, encodeBalanceOf(aa))]);
          tokens.set(key, { ...m, bal: word(balHex) });
        }),
    );
    const plan = assets.length ? planCalls(assets, { to, eth, dep, prefund: effectivePrefund, tokens, chain }) : { calls: [], lines: [], ethOut: 0n, epOut: 0n };
    if (plan.err) return `Cannot prepare this UserOp: ${plan.err}`;
    const calls = [...plan.calls, ...rawCalls];
    const ethOut = plan.ethOut + rawCalls.reduce((s, c) => s + c.value, 0n);
    const miss = missingPrefund(eth, dep, ethOut, plan.epOut, effectivePrefund);
    if (miss) return `Cannot prepare this UserOp: ${PREFUND_COPY[miss]}`;
    const callData =
      calls.length === 1
        ? adapter.encodeExecute(calls[0].to, calls[0].value, calls[0].data)
        : adapter.encodeExecuteBatch(calls);
    const packed = adapter.packUserOp({
      sender: aa,
      nonce: word(nonceHex),
      initCode: '0x',
      callData,
      ...gas,
      ...fees,
      paymasterAndData,
      signature: DUMMY65,
    });
    const userOpHash = adapter.hashUserOp(packed, chain);
    let boundIntentRec = null;
    if (a.intent != null) {
      boundIntentRec = bindIntent(userOpHash, a.intent);
    }
    const lines = [
      `Dry-run PackedUserOperation v0.7 draft — ${aa} on ${name} (ERC-7579 / EntryPoint v0.7).`,
      '',
    ];
    if (hasAssets) lines.push(`To: ${to}`, ...plan.lines);
    if (rawCalls.length) {
      lines.push(...rawCalls.map((c) => `- ${callLine(c, null)}`));
    }
    lines.push(
      '',
      `callData (ERC-7579 execute, ${calls.length === 1 ? 'single' : 'batch'}):`,
      callData,
      '',
      'PackedUserOperation v0.7 draft:',
      packedOpJson(packed),
      '',
      `userOpHash: ${userOpHash} — packed locally (EntryPoint v0.7 ${adapter.entryPoint}).`,
      '',
      `Prefund ${prefund} wei (${fmtAmt(prefund, 18, 'ETH')}) = (callGas ${gas.callGasLimit} + verification ${gas.verificationGasLimit} + preVerification ${gas.preVerificationGas}) × maxFee ${fmtAmt(fees.maxFeePerGas, 9, 'gwei')}.`,
    );
    if (boundIntentRec) lines.push('', `Intent bound: ${boundIntentRec.intentHash}`);
    lines.push('', `handleOps (v0.7) to ${adapter.entryPoint}:`, adapter.encodeHandleOps(packed, eoa));
    return lines.join('\n');
  });
}

async function prepareUserOp(a) {
  const eoa = needAddress(a.eoa, 'owner EOA');
  const chain = normChain(a.chain);
  const hasAssets = Array.isArray(a.assets) && a.assets.length > 0;
  const hasCalls = Array.isArray(a.calls) && a.calls.length > 0;
  if (!hasAssets && !hasCalls) {
    throw new Error('Pass assets (eth/token/deposit send helpers) or calls (arbitrary { to, value, data }) — both land in one UserOp.');
  }
  const assets = hasAssets ? normAssets(a.assets) : [];
  const rawCalls = hasCalls ? normCalls(a.calls) : [];
  const adapter = getAdapter(a.account_version);
  if (adapter.id === 'erc7579-v07') {
    return prepareUserOpV07(a, chain, adapter, assets, rawCalls);
  }
  return withChain(chain, a, async () => {
    const r = await resolveOnChain(eoa);
    const name = CHAINS[chain].name;
    if (!r.picked.aa) {
      return `${newAccountsWait(name)} ${eoa} has no live or funded older account on this chain.`;
    }
    if (!r.picked.deployed) return createText(r, eoa, chain);
    if (!r.execOk) {
      return `The account at ${r.picked.aa} is not a Kernel 0.2.x implementation this wallet sends with (${r.impl || 'unknown'}). Don’t send.`;
    }
    const nLegs = assets.length + rawCalls.length;
    if (nLegs > 1 && !r.batch) {
      return `This Kernel is ${kernelEip712Version(r.impl)} — no executeBatch, one call per UserOp. Re-run with a single asset or call.`;
    }
    const aa = r.picked.aa;
    const to = hasAssets ? (a.to ? needAddress(a.to, 'destination') : eoa) : null;
    const [nonceHex, block, ethHex, depHex] = await Promise.all([
      call(ENTRY_POINT, encodeGetNonce(aa)),
      jrpc(getRpcUrl(), 'eth_getBlockByNumber', ['latest', false]),
      jrpc(getRpcUrl(), 'eth_getBalance', [aa, 'latest']),
      call(ENTRY_POINT, encodeBalanceOf(aa)),
    ]);
    if (hasAssets) {
      const dErr = destError({ dest: to, aa });
      if (dErr) throw new Error(dErr);
    }
    const fees = feesFromBlock(block);
    const gas = opGas(nLegs);
    const prefund = requiredPrefund(gas.callGasLimit, gas.verificationGasLimit, gas.preVerificationGas, fees.maxFeePerGas);
    const paymasterAndData = a.paymasterAndData != null ? needHex(a.paymasterAndData, 'paymasterAndData') : '0x';
    const pmParsed = parsePaymasterAndData(paymasterAndData);
    if (pmParsed.error) throw new Error(pmParsed.error);
    if (pmParsed.hasPaymaster) {
      const pol = loadPolicy();
      const pmCheck = validatePaymasterPolicy({ ...gas, ...fees, paymasterAndData }, pol, { prefund });
      if (!pmCheck.ok) throw new Error(pmCheck.error);
    }
    const effectivePrefund = pmParsed.hasPaymaster ? 0n : prefund;
    const eth = word(ethHex);
    const dep = word(depHex);
    const tokens = new Map();
    await Promise.all(
      assets
        .filter((x) => x.kind === 'token')
        .map(async (x) => {
          const key = x.token.toLowerCase();
          if (tokens.has(key)) return;
          const [m, balHex] = await Promise.all([tokenMeta(x.token), call(x.token, encodeBalanceOf(aa))]);
          tokens.set(key, { ...m, bal: word(balHex) });
        }),
    );
    const plan = assets.length ? planCalls(assets, { to, eth, dep, prefund: effectivePrefund, tokens, chain }) : { calls: [], lines: [], ethOut: 0n, epOut: 0n };
    if (plan.err) return `Cannot prepare this UserOp: ${plan.err}`;
    const calls = [...plan.calls, ...rawCalls];
    const ethOut = plan.ethOut + rawCalls.reduce((s, c) => s + c.value, 0n);
    const miss = missingPrefund(eth, dep, ethOut, plan.epOut, effectivePrefund);
    if (miss) return `Cannot prepare this UserOp: ${PREFUND_COPY[miss]}`;
    const callData =
      calls.length === 1 ? encodeExecute(calls[0].to, calls[0].value, calls[0].data) : encodeExecuteBatch(calls);
    const op = {
      sender: aa,
      nonce: word(nonceHex),
      initCode: '0x',
      callData,
      ...gas,
      ...fees,
      paymasterAndData,
      signature: packSudoSignature(DUMMY65),
    };
    const userOpHash = hashUserOp(op, chain);
    let boundIntentRec = null;
    if (a.intent != null) {
      boundIntentRec = bindIntent(userOpHash, a.intent);
    }
    const sim = a.simulate === false ? '' : await simulateText(op, eoa);
    let diffSummary = '';
    if (a.simulate !== false && boundIntentRec) {
      const diffSim = await simulateStateDiff(op, { intent: boundIntentRec.intent, requireSimulation: false });
      if (diffSim.supported) diffSummary = formatStateDiffSummary(diffSim);
    }
    const lines = [
      `Dry-run UserOp draft — ${aa} on ${name} (Kernel ${kernelEip712Version(r.impl) || 'unknown'}). Unsigned until sign_userop.`,
      '',
    ];
    if (hasAssets) lines.push(`To: ${to}`, ...plan.lines);
    if (rawCalls.length) {
      const meta = new Map();
      await Promise.all(
        rawCalls
          .filter((c) => decodeInner(c.data).kind === 'transfer')
          .map(async (c) => {
            const k = c.to.toLowerCase();
            if (!meta.has(k)) meta.set(k, await tokenMeta(c.to).catch(() => null));
          }),
      );
      lines.push(...rawCalls.map((c) => `- ${callLine(c, meta)}`));
    }
    lines.push(
      '',
      `callData (Kernel ${calls.length === 1 ? 'execute' : 'executeBatch'}):`,
      callData,
      '',
      'UserOperation v0.6 draft:',
      opJson(op),
      '',
      `userOpHash: ${userOpHash} — packed locally (EntryPoint v0.6). A node cannot substitute this hash. sign_userop packs the signature (session plugin or 0x00000000 ‖ 65-byte owner ECDSA). The hash does not cover the signature field.`,
      '',
      `Prefund ${prefund} wei (${fmtAmt(prefund, 18, 'ETH')}) = (callGas ${gas.callGasLimit} + verification ${gas.verificationGasLimit} + preVerification ${gas.preVerificationGas}) × maxFee ${fmtAmt(fees.maxFeePerGas, 9, 'gwei')}. EntryPoint takes it from the deposit first, then Kernel ETH. The EOA pays the outer handleOps tx gas itself.`,
    );
    if (boundIntentRec) lines.push('', `Intent bound: ${boundIntentRec.intentHash}`);
    if (sim) lines.push('', `Simulation: ${sim}`);
    if (diffSummary) lines.push('', diffSummary);
    lines.push(
      '',
      `Next: sign_userop on this UserOp, then submit_userop (dry_run default). Live handleOps needs live: true plus policy. Human path: ${gatewayUrl(chain)}. handleOps to ${ENTRY_POINT}:`,
      encodeHandleOps(op, eoa),
    );
    return lines.join('\n');
  });
}

function decodeInner(data) {
  const h = stripHex(data);
  if (!h) return { kind: 'eth' };
  const sel = h.slice(0, 8);
  if (sel === 'a9059cbb' && h.length >= 136) {
    return { kind: 'transfer', to: '0x' + h.slice(8 + 24, 8 + 64), amount: BigInt('0x' + h.slice(72, 136)) };
  }
  if (sel === '205c2878' && h.length >= 136) {
    return { kind: 'withdrawTo', to: '0x' + h.slice(8 + 24, 8 + 64), amount: BigInt('0x' + h.slice(72, 136)) };
  }
  return { kind: 'raw', selector: '0x' + sel, bytes: h.length / 2 };
}

export function decodeCallData(callData) {
  needHex(callData, 'callData');
  return decodeCallDataInner(callData);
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

export function normOp(raw) {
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

function callLine(c, meta) {
  const inner = decodeInner(c.data);
  if (inner.kind === 'eth') return `${fmtAmt(c.value, 18, 'ETH', Infinity)} → ${c.to} (native ETH)`;
  if (inner.kind === 'transfer') {
    const m = meta && meta.get(c.to.toLowerCase());
    const amt = m ? fmtAmt(inner.amount, m.decimals, m.symbol, Infinity) : `${inner.amount} base units`;
    return `ERC-20 transfer ${amt} → ${inner.to} on ${c.to}${m ? '' : ' (metadata unread)'}`;
  }
  if (inner.kind === 'withdrawTo') {
    return `EntryPoint withdrawTo ${fmtAmt(inner.amount, 18, 'ETH', Infinity)} → ${inner.to} (Deposit out)`;
  }
  return `call ${c.to} value ${fmtAmt(c.value, 18, 'ETH', Infinity)} data ${inner.selector}… (${inner.bytes} bytes)`;
}

async function explainUserOp(a) {
  const hasOp = a.userOp != null && a.userOp !== '';
  const hasCd = typeof a.callData === 'string' && a.callData.trim();
  if (!hasOp && !hasCd) throw new Error('Pass a userOp (object or JSON string) or callData (hex).');
  let rawOpObj = null;
  if (hasOp) {
    if (typeof a.userOp === 'string') {
      try {
        rawOpObj = JSON.parse(a.userOp);
      } catch {
        throw new Error('userOp string must be JSON.');
      }
    } else {
      rawOpObj = a.userOp;
    }
  }
  const adapter = a.account_version
    ? getAdapter(a.account_version)
    : rawOpObj
      ? detectAdapterFromUserOp(rawOpObj)
      : detectAdapterFromCallData(a.callData);

  if (adapter.id === 'erc7579-v07') {
    const unpacked = rawOpObj ? adapter.unpackUserOp(rawOpObj) : null;
    const callData = unpacked ? unpacked.callData : needHex(a.callData, 'callData');
    const decoded = adapter.decodeCallData(callData);
    const lines = [];
    if (unpacked) {
      const pre = requiredPrefund(
        unpacked.callGasLimit,
        unpacked.verificationGasLimit,
        unpacked.preVerificationGas,
        unpacked.maxFeePerGas,
      );
      lines.push(
        `PackedUserOperation v0.7, read against ERC-7579 / EntryPoint v0.7 (${adapter.entryPoint}):`,
        `- sender ${unpacked.sender} · nonce ${unpacked.nonce}`,
        `- initCode ${stripHex(unpacked.initCode) ? 'SET' : 'empty'} · paymasterAndData ${stripHex(unpacked.paymasterAndData) ? 'SET' : 'empty (no paymaster)'}`,
        `- gas: call ${unpacked.callGasLimit} · verification ${unpacked.verificationGasLimit} · preVerification ${unpacked.preVerificationGas}`,
        `- fees: maxFee ${fmtAmt(unpacked.maxFeePerGas, 9, 'gwei', Infinity)} · maxPriority ${fmtAmt(unpacked.maxPriorityFeePerGas, 9, 'gwei', Infinity)}`,
        `- prefund ${pre} wei (${fmtAmt(pre, 18, 'ETH')})`,
        '',
      );
    }
    if (decoded.kind === 'installModule' || decoded.kind === 'uninstallModule') {
      lines.push(
        `callData: ERC-7579 ${decoded.kind} (moduleTypeId ${decoded.moduleTypeId}, module ${decoded.module}, data ${decoded.data})`,
      );
    } else if (decoded.kind === 'other') {
      lines.push(`callData selector ${decoded.selector} is not ERC-7579 execute / installModule / uninstallModule.`);
    } else {
      lines.push(
        `callData: ERC-7579 ${decoded.kind} (${decoded.callType}, execType ${decoded.execType}), ${decoded.calls.length} call${decoded.calls.length === 1 ? '' : 's'}:`,
      );
      decoded.calls.forEach((c, i) => lines.push(`${i + 1}. ${callLine(c, null)}`));
    }
    return lines.join('\n');
  }

  const op = hasOp ? normOp(a.userOp) : null;
  const callData = op ? op.callData : needHex(a.callData, 'callData');
  const decoded = decodeCallData(callData);
  const lines = [];
  if (op) {
    const pre = requiredPrefund(op.callGasLimit, op.verificationGasLimit, op.preVerificationGas, op.maxFeePerGas);
    const sig = stripHex(op.signature);
    const mode = sig.slice(0, 8);
    const pmInfo = parsePaymasterAndData(op.paymasterAndData);
    const pmDesc = pmInfo.hasPaymaster
      ? `SET (paymaster ${pmInfo.paymaster}, ${pmInfo.dataBytes} data bytes — requires policy paymaster_policy)`
      : stripHex(op.paymasterAndData)
        ? `SET (malformed: ${pmInfo.error})`
        : 'empty (no paymaster)';
    lines.push(
      'UserOperation v0.6, read against Kernel 0.2.x / EntryPoint v0.6:',
      `- sender ${op.sender} · nonce ${op.nonce}`,
      `- initCode ${stripHex(op.initCode) ? 'SET — this wallet sends empty initCode; a set initCode is a different path' : 'empty'} · paymasterAndData ${pmDesc}`,
      `- gas: call ${op.callGasLimit} · verification ${op.verificationGasLimit} · preVerification ${op.preVerificationGas}`,
      `- fees: maxFee ${fmtAmt(op.maxFeePerGas, 9, 'gwei', Infinity)} · maxPriority ${fmtAmt(op.maxPriorityFeePerGas, 9, 'gwei', Infinity)}`,
      `- prefund ${pre} wei (${fmtAmt(pre, 18, 'ETH')}) — EntryPoint takes it from the deposit first, then Kernel ETH`,
      `- signature ${!sig ? 'empty (unsigned draft)' : mode === SIG_SUDO ? 'mode 0x00000000 — ECDSA sudo: the owner EOA signs the userOpHash' : mode === '00000001' ? 'mode 0x00000001 — plugin (session-key validator)' : mode === '00000002' ? 'mode 0x00000002 — enable validator + UserOp' : `mode 0x${mode} — not ECDSA sudo / session plugin / enable`}`,
      '',
    );
  }
  if (decoded.kind === 'other') {
    const inner = decodeInner(callData);
    if (inner.kind === 'transfer' || inner.kind === 'withdrawTo') {
      lines.push(`callData is a raw ${inner.kind}, not wrapped in Kernel execute: ${callLine({ to: '(the called contract)', value: 0n, data: callData })}`);
    } else {
      lines.push(`callData selector ${decoded.selector} is not Kernel execute (0x${EXECUTE_SEL}) or executeBatch (0x${EXECUTE_BATCH_SEL}).`);
    }
  } else {
    let meta = null;
    if (a.chain != null) {
      const chain = normChain(a.chain);
      meta = await withChain(chain, a, async () => {
        const m = new Map();
        await Promise.all(
          decoded.calls
            .filter((c) => decodeInner(c.data).kind === 'transfer')
            .map(async (c) => {
              const k = c.to.toLowerCase();
              if (!m.has(k)) m.set(k, await tokenMeta(c.to).catch(() => null));
            }),
        );
        return m;
      });
    }
    if (decoded.kind === 'execute' && decoded.operation !== 0) {
      lines.push(`callData: Kernel execute with operation ${decoded.operation} — this wallet only sends operation 0.`);
    } else {
      lines.push(`callData: Kernel ${decoded.kind}, ${decoded.calls.length} call${decoded.calls.length === 1 ? '' : 's'}:`);
    }
    decoded.calls.forEach((c, i) => lines.push(`${i + 1}. ${callLine(c, meta)}`));
  }
  if (op) {
    const w = buildWysiwysSummary({
      userOp: op,
      chainId: a.chain != null ? normChain(a.chain) : null,
    });
    lines.push('', `WYSIWYS summaryHash: ${w.summaryHash}`, ...w.summaryLines);
  }
  lines.push(
    '',
    'Revert hints: AA21 — prefund shortfall (add ETH to the Kernel or to its EntryPoint deposit, or send less). AA23 — validation reverted; not a signature miss. AA24 — signature error; this wallet retries eth_sign after personal_sign. The userOpHash does not cover the signature field.',
  );
  return lines.join('\n');
}

async function walletUrl() {
  const here = dirname(fileURLToPath(import.meta.url));
  const dist = join(here, '..', 'onchain-ui', 'dist', 'index.html');
  const lines = [
    `VersionHost: ${VERSION_HOST} (Ethereum and Base)`,
    `Pin: html() keccak at that contract, not a gateway.`,
    `web3://${VERSION_HOST}`,
    `HTTPS (ERC-5219 gateway): ${WALLET_URL}`,
    `Base: ${gatewayUrl(8453)}`,
  ];
  if (existsSync(dist)) lines.push(`Local freeze: ${dist} (same page, opens from disk)`);
  lines.push(
    '',
    'Connect the owner account, and create the Kernel once per chain if it is missing. Agents sign and submit handleOps here when a keystore or session is unlocked under policy.',
  );
  return lines.join('\n');
}

function rejectSecrets(a) {
  if (a && (a.passphrase || a.password || a.private_key || a.mnemonic || a.seed || a.secret || a.keystore_pass)) {
    throw new Error('Do not pass secrets as tool arguments. Use BLACKSMITH_KEYSTORE_PASS_FILE or keystore-cli.');
  }
}

function formatKeystoreStatus(s, rel, p, viaDaemon) {
  const lines = [
    `Owner keystore ${s.onDisk ? 'on disk' : 'missing'} at ${s.path}${viaDaemon ? ' (via signerd)' : ''}`,
    s.address ? `- address ${s.address}` : '- none yet — node mcp/keystore-cli.mjs import',
    s.unlocked ? `- signing allowed until ${new Date(s.until).toISOString()}. The private key is decrypted for each signature and not kept.` : '- locked',
    `Relayer keystore ${rel.onDisk ? 'on disk' : 'missing'} at ${rel.path}`,
    rel.address ? `- address ${rel.address}` : '- none yet — node mcp/keystore-cli.mjs relayer-generate',
    rel.unlocked ? `- outer gas relay allowed until ${new Date(rel.until).toISOString()}.` : '- locked',
    process.env.BLACKSMITH_KEYSTORE_PASS
      ? '- BLACKSMITH_KEYSTORE_PASS is ignored. Use BLACKSMITH_KEYSTORE_PASS_FILE mode 0600.'
      : '- passphrase file, mode 0600',
    p.error
      ? `- policy INVALID (${p.error})`
      : `- policy ${p.missing ? 'not found. Copy mcp/policy.example.json before sign or live submit.' : p.path}${p.signed ? ` (owner-signed by ${p.signer})` : ''}`,
  ];
  return lines.join('\n');
}

async function keystoreTool(a) {
  rejectSecrets(a);
  const action = String((a && a.action) || 'status').toLowerCase();
  const role = a && a.role ? String(a.role).toLowerCase() : '';
  if (role && role !== 'owner' && role !== 'relayer') {
    throw new Error('keystore role must be owner or relayer.');
  }
  if (shouldUseSignerd()) {
    if (action === 'status') {
      const r = await signerdCall('keystore.status');
      return formatKeystoreStatus(r.owner, r.relayer, r.policy, true);
    }
    if (action === 'unlock') {
      const r = await signerdCall('keystore.unlock', { role: role || 'owner' });
      return `Unlocked ${r.role} ${r.address} in signerd with TTL. Passphrase and key material are not returned.`;
    }
    if (action === 'lock') {
      const r = await signerdCall('keystore.lock', { role: role || 'all' });
      return `Locked ${r.role} in signerd. Memory wiped.`;
    }
    throw new Error('keystore action must be status, unlock, or lock.');
  }
  if (action === 'status') {
    return formatKeystoreStatus(keystoreStatus(), relayerStatus(), policyStatus(), false);
  }
  if (action === 'unlock') {
    if (role === 'relayer') {
      const addr = relayerUnlock();
      return `Unlocked relayer ${addr} in memory with TTL. Passphrase and key material are not returned.`;
    }
    const addr = keystoreUnlock();
    try {
      sessionUnlock();
    } catch {
    }
    return `Unlocked owner ${addr} in memory with TTL. Passphrase and key material are not returned.`;
  }
  if (action === 'lock') {
    if (role === 'relayer') {
      relayerLock();
      return 'Relayer keystore locked. Memory wiped.';
    }
    if (role === 'owner') {
      keystoreLock();
      sessionLock();
      return 'Owner keystore and session key locked. Memory wiped.';
    }
    keystoreLock();
    relayerLock();
    sessionLock();
    return 'Owner keystore, relayer keystore, and session key locked. Memory wiped.';
  }
  throw new Error('keystore action must be status, unlock, or lock.');
}

function formatReconcileResult(res) {
  const lines = [
    `Session reconcile for ${res.account}${res.chainId != null ? ` (chain ${res.chainId})` : ''}:`,
    `- nonces: lastNonce=${res.lastNonce} · invalidNonce=${res.invalidNonce}`,
    `- summary: ${res.summary.total} checked · ${res.summary.synced} synced · ${res.summary.drifted} drifted · ${res.summary.orphaned_onchain} orphaned on-chain · ${res.summary.stale} stale`,
  ];
  if (!res.entries.length) {
    lines.push('No local or extra session keys to reconcile.');
    return lines.join('\n');
  }
  lines.push('');
  for (const e of res.entries) {
    lines.push(`- ${e.session} [${e.status}]${e.drift ? ' DRIFT' : ''}: ${e.detail}`);
    if (e.disable_calldata) {
      lines.push(`  disable callData: ${e.disable_calldata}`);
    }
  }
  return lines.join('\n');
}

async function sessionTool(a) {
  rejectSecrets(a);
  const action = String((a && a.action) || 'status').toLowerCase();
  if (shouldUseSignerd()) {
    if (action === 'status') {
      const s = await signerdCall('session.status');
      return `Session keys at ${s.path} (via signerd): ${s.count} stored, ${s.unlocked ? 'one unlocked' : 'locked'}. Addresses only — no private keys.\n${JSON.stringify(s.active, null, 2)}`;
    }
    if (action === 'create') {
      const rec = await signerdCall('session.create', {
        targets: a.targets,
        selectors: a.selectors,
        permissions: a.permissions,
        from_policy: a.from_policy === true,
        value_limit: a.value_limit,
        valid_until: a.valid_until,
        ttl_seconds: a.ttl_seconds,
        perpetual: a.perpetual === true,
        unrestricted: a.unrestricted,
      });
      return [
        `Created session key ${rec.address} (encrypted on disk via signerd, validUntil ${rec.validUntil}). Private key is not returned.`,
        rec.unrestricted
          ? 'On-chain this key is owner-equivalent (merkleRoot 0). policy.json still gates every signature. Enable needs one target and one 4-byte selector. That call is what the enable UserOp runs. Later calls are not limited to it.'
          : `Enable installs a merkle root of these target and selector permissions${rec.permissionsCount ? ` (${rec.permissionsCount} compiled on-chain rules)` : ''}. Day-to-day sends carry the matching proof.`,
        ...(rec.warnings && rec.warnings.length ? ['', 'Local-only policy rules (not enforced on-chain):', ...rec.warnings.map((w) => `- ${w}`)] : []),
        'Enable on-chain with session action enable (owner unlocked). Kernel 0.2.1 signs execute only. 0.2.2 and later sign execute, then executeBatch after the first is in a block. Day-to-day sends use plugin mode 0x00000001.',
      ].join('\n');
    }
    if (action === 'unlock') {
      const r = await signerdCall('session.unlock', { session: a.session });
      return `Session ${r.address} unlocked in signerd. Private key is not returned.`;
    }
    if (action === 'enable') {
      const chain = normChain(a.chain);
      const eoa = needAddress(a.eoa, 'owner EOA');
      const r = await signerdCall('session.enable', {
        chain,
        rpc: a.rpc,
        alchemy: a.alchemy,
        eoa,
        session: a.session,
      });
      return r.text;
    }
    if (action === 'revoke') {
      const sk = needAddress(a.session, 'session');
      await signerdCall('session.revoke', { session: sk });
      if (a.chain == null) return `Removed and permanently tombstoned local session ${sk} (via signerd). Pass chain and eoa to draft on-chain disable callData.`;
      const chain = normChain(a.chain);
      return withChain(chain, a, async () => {
        const eoa = needAddress(a.eoa, 'owner EOA');
        const r = await resolveOnChain(eoa);
        const callData = encodeExecute(SESSION_KEY_VALIDATOR, 0n, encodeSessionDisableCall(sk));
        return `Local session removed and permanently tombstoned. On-chain disable is a sudo UserOp from ${r.picked.aa}:\n${callData}`;
      });
    }
    if (action === 'tombstones') {
      const t = await signerdCall('session.tombstones');
      return `Revoked-key tombstones (via signerd): ${t.keys.length} key(s), globalEpoch=${t.globalEpoch}, chainValid=${t.ok}.\n${JSON.stringify(t, null, 2)}`;
    }
    if (action === 'reconcile') {
      const chain = normChain(a.chain);
      const res = await signerdCall('session.reconcile', {
        chain,
        rpc: a.rpc,
        alchemy: a.alchemy,
        account: a.account,
        eoa: a.eoa,
        extra_sessions: a.extra_sessions,
      });
      return formatReconcileResult(res);
    }
    throw new Error('session action must be status, create, unlock, enable, revoke, reconcile, or tombstones.');
  }
  if (action === 'status') {
    const s = sessionStatus();
    return `Session keys at ${s.path}: ${s.count} stored, ${s.unlocked ? 'one unlocked' : 'locked'}. Addresses only — no private keys.\n${JSON.stringify(s.active, null, 2)}`;
  }
  if (action === 'create') {
    const rec = sessionCreate({
      targets: a.targets,
      selectors: a.selectors,
      permissions: a.permissions,
      fromPolicy: a.from_policy === true,
      valueLimit: a.value_limit,
      validUntil: a.valid_until,
      ttlSeconds: a.ttl_seconds,
      perpetual: a.perpetual === true,
      unrestricted: a.unrestricted,
    });
    return [
      `Created session key ${rec.address} (encrypted on disk, validUntil ${rec.validUntil}). Private key is not returned.`,
      rec.unrestricted
        ? 'On-chain this key is owner-equivalent (merkleRoot 0). policy.json still gates every signature. Enable needs one target and one 4-byte selector. That call is what the enable UserOp runs. Later calls are not limited to it.'
        : `Enable installs a merkle root of these target and selector permissions${rec.permissionsCount ? ` (${rec.permissionsCount} compiled on-chain rules)` : ''}. Day-to-day sends carry the matching proof.`,
      ...(rec.warnings && rec.warnings.length ? ['', 'Local-only policy rules (not enforced on-chain):', ...rec.warnings.map((w) => `- ${w}`)] : []),
      'Enable on-chain with session action enable (owner unlocked). Kernel 0.2.1 signs execute only. 0.2.2 and later sign execute, then executeBatch after the first is in a block. Day-to-day sends use plugin mode 0x00000001.',
    ].join('\n');
  }
  if (action === 'unlock') {
    return `Session ${sessionUnlock(a.session)} unlocked in memory. Private key is not returned.`;
  }
  if (action === 'enable') {
    const chain = normChain(a.chain);
    return withChain(chain, a, async () => {
      const eoa = needAddress(a.eoa, 'owner EOA');
      const r = await resolveOnChain(eoa);
      if (!r.picked.deployed) throw new Error('Kernel must be live before enabling a session key.');
      const modes = kernelEnableModes(r.impl);
      const version = kernelEip712Version(r.impl);
      if (!modes.length || !version) {
        throw new Error('This Kernel implementation cannot enable a session key. Owner sudo can still send.');
      }
      sessionUnlock(a.session);
      const session = unlockedSession();
      const nonceRaw = String(
        await call(SESSION_KEY_VALIDATOR, '0x7ecebe00' + String(r.picked.aa).replace(/^0x/i, '').toLowerCase().padStart(64, '0')),
      ).replace(/^0x/i, '');
      const lastNonce = BigInt('0x' + nonceRaw.padStart(128, '0').slice(0, 64));
      const sessNonce = lastNonce + 1n;
      const fees = feesFromBlock(await jrpc(getRpcUrl(), 'eth_getBlockByNumber', ['latest', false]));
      // Enable mode also runs SessionKeyValidator.enable and the permission proof inside verification gas.
      const gas = { ...opGas(1), verificationGasLimit: 1000000n };
      const nonceHex = await call(ENTRY_POINT, encodeGetNonce(r.picked.aa));
      const epNonce = word(nonceHex);
      const base = {
        sender: r.picked.aa,
        initCode: '0x',
        ...gas,
        ...fees,
        paymasterAndData: '0x',
        signature: packSudoSignature(DUMMY65),
      };
      const parts = [
        `${modes.length === 1 ? 'One enable UserOp is' : 'Enable UserOps are'} signed and held here. Submit them in this order. The signatures are not in this reply.`,
        modes.length > 1
          ? 'Submit the execute hash and wait until it is in a block. The executeBatch hash uses the next session nonce, so a dry-run before that reverts with invalid nonce.'
          : '',
        `Domain version ${version}.`,
        'Each enable call is the bare selector, so the target can revert it and the UserOperationEvent can show success false. The session is installed during validation either way.',
        '',
      ];
      const touches = [];
      for (const target of session.targets) {
        for (const sig of session.selectors) {
          const hex = String(sig).replace(/^0x/i, '').toLowerCase();
          touches.push({ to: target, data: '0x' + hex });
        }
      }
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
        const signed = await attachEnableSignature(op, chain, r.picked.aa, session, sessNonce + BigInt(n), version);
        parts.push(mode, signedOpJson(signed.op), `userOpHash ${signed.userOpHash}`, '');
        n += 1;
      }
      return parts.join('\n');
    });
  }
  if (action === 'revoke') {
    const sk = needAddress(a.session, 'session');
    sessionRevokeLocal(sk);
    purgeSignedForSession(sk);
    if (a.chain == null) return `Removed and permanently tombstoned local session ${sk}. Pass chain and eoa to draft on-chain disable callData.`;
    const chain = normChain(a.chain);
    return withChain(chain, a, async () => {
      const eoa = needAddress(a.eoa, 'owner EOA');
      const r = await resolveOnChain(eoa);
      const callData = encodeExecute(SESSION_KEY_VALIDATOR, 0n, encodeSessionDisableCall(sk));
      return `Local session removed and permanently tombstoned. On-chain disable is a sudo UserOp from ${r.picked.aa}:\n${callData}`;
    });
  }
  if (action === 'tombstones') {
    const t = listTombstones();
    return `Revoked-key tombstones: ${t.keys.length} key(s), globalEpoch=${t.globalEpoch}, chainValid=${t.ok}.\n${JSON.stringify(t, null, 2)}`;
  }
  if (action === 'reconcile') {
    const chain = normChain(a.chain);
    return withChain(chain, a, async () => {
      const { aa } = await accountArg(a);
      const res = await reconcileSessions({
        account: aa,
        chainId: chain,
        extraKeys: Array.isArray(a.extra_sessions) ? a.extra_sessions : [],
      });
      return formatReconcileResult(res);
    });
  }
  throw new Error('session action must be status, create, unlock, enable, revoke, reconcile, or tombstones.');
}

function formatPendingApproval(r) {
  const lines = [
    `status: pending_approval`,
    `approval_id: ${r.approval_id}`,
    `userOpHash: ${r.userOpHash}`,
    ...(r.summaryHash ? [`summaryHash: ${r.summaryHash}`] : []),
    `expires_at: ${new Date(Number(r.expires_at)).toISOString()}`,
    ...(r.reason ? [`reason: ${r.reason}`] : []),
    ...(r.wysiwysSummary ? ['', r.wysiwysSummary] : []),
    '',
    `Operator review: node mcp/approve-cli.mjs inspect ${r.approval_id}`,
    `Operator approve: node mcp/approve-cli.mjs approve ${r.approval_id}${r.summaryHash ? ` --summary-hash ${r.summaryHash}` : ''}`,
  ];
  return lines.join('\n');
}

async function signUserOpTool(a) {
  rejectSecrets(a);
  const op = normOp(a.userOp);
  const chain = normChain(a.chain);
  if (shouldUseSignerd()) {
    const signed = await signerdCall('userop.sign', {
      userOp: op,
      chain,
      rpc: a.rpc,
      alchemy: a.alchemy,
      signer: a.signer,
      intent: a.intent,
      expectedSummaryHash: a.summary_hash || '',
      delegation: a.delegation || null,
    });
    if (signed.status === 'pending_approval') return formatPendingApproval(signed);
    const who = signed.session || signed.owner || signed.signer;
    return [
      `Signed with ${signed.signer} ${who} (via signerd). The signature stays in signerd. submit_userop uses the userOpHash.`,
      '',
      signed.opJson,
      '',
      `userOpHash: ${signed.userOpHash}`,
      ...(signed.summaryHash ? [`summaryHash: ${signed.summaryHash}`] : []),
    ].join('\n');
  }
  return withChain(chain, a, async () => {
    const signed = await signUserOp(op, {
      signer: a.signer,
      chainId: chain,
      intent: a.intent,
      expectedSummaryHash: a.summary_hash || '',
      delegation: a.delegation || null,
    });
    if (signed.status === 'pending_approval') return formatPendingApproval(signed);
    const who = signed.session || signed.owner || signed.signer;
    return [
      `Signed with ${signed.signer} ${who}. The signature stays in this process. submit_userop uses the userOpHash.`,
      '',
      signedOpJson(signed.op),
      '',
      `userOpHash: ${signed.userOpHash}`,
      ...(signed.summaryHash ? [`summaryHash: ${signed.summaryHash}`] : []),
    ].join('\n');
  });
}

async function submitUserOpTool(a) {
  rejectSecrets(a);
  const op = normOp(a.userOp);
  const chain = normChain(a.chain);
  if (shouldUseSignerd()) {
    const r = await signerdCall('userop.submit', {
      userOp: op,
      chain,
      rpc: a.rpc,
      alchemy: a.alchemy,
      eoa: a.eoa,
      live: a.live === true,
      dry_run: a.dry_run,
      gasPayer: a.gas_payer,
      intent: a.intent,
      expectedSummaryHash: a.summary_hash || '',
      delegation: a.delegation || null,
    });
    if (r.status === 'pending_approval') return formatPendingApproval(r);
    if (r.dry_run) {
      return `Dry-run submit — not broadcast.\nuserOpHash ${r.userOpHash}\nSimulation: ${r.simulation}${r.stateDiffSummary ? `\n${r.stateDiffSummary}` : ''}`;
    }
    return `Live EntryPoint.handleOps submitted (gas payer: ${r.gasPayer} ${r.from}).\nuserOpHash ${r.userOpHash}\ntx ${r.txHash}`;
  }
  return withChain(chain, a, async (s) => {
    const r = await submitUserOp(op, {
      live: a.live === true,
      dry_run: a.dry_run,
      chain,
      eoa: a.eoa,
      gasPayer: a.gas_payer,
      intent: a.intent,
      expectedSummaryHash: a.summary_hash || '',
      delegation: a.delegation || null,
      exclusiveRpc: s.custom,
    });
    if (r.status === 'pending_approval') return formatPendingApproval(r);
    if (r.dry_run) {
      return `Dry-run submit — not broadcast.\nuserOpHash ${r.userOpHash}\nSimulation: ${r.simulation}${r.stateDiffSummary ? `\n${r.stateDiffSummary}` : ''}`;
    }
    return `Live EntryPoint.handleOps submitted (gas payer: ${r.gasPayer} ${r.from}).\nuserOpHash ${r.userOpHash}\ntx ${r.txHash}`;
  });
}

function formatPlanSummary(plan) {
  const lines = [
    ...(plan.dry_run ? ['Dry run only. Saved plan progress is unchanged.'] : []),
    `plan_id: ${plan.plan_id}`,
    `status: ${plan.status}`,
    `chain_id: ${plan.chain_id} · sender: ${plan.sender}`,
    `plan_hash: ${plan.plan_hash}`,
    `expires_at: ${new Date(Number(plan.expires_at)).toISOString()}`,
    `abort_on_failure: ${plan.abort_on_failure}`,
    ...(plan.aggregate
      ? [`aggregate: native=${plan.aggregate.native_wei} wei · gas=${plan.aggregate.gas_wei} wei`]
      : []),
    ...(plan.abort_reason ? [`abort_reason: ${plan.abort_reason}`] : []),
    'steps:',
  ];
  for (const s of plan.steps || []) {
    lines.push(
      `  - ${s.step_id} [${s.status}] deps=[${(s.depends_on || []).join(', ')}] op=${s.user_op_hash} summaryHash=${s.wysiwys_summary_hash}${s.tx_hash ? ` tx=${s.tx_hash}` : ''}${s.approval_id ? ` approval=${s.approval_id}` : ''}${s.error ? ` error="${s.error}"` : ''}`,
    );
  }
  return lines.join('\n');
}

async function planUserOpsTool(a) {
  rejectSecrets(a);
  const action = String((a && a.action) || 'create').toLowerCase();
  if (action === 'create') {
    const planSpec = {
      chain: a.chain,
      sender: a.account || a.sender,
      expires_at: a.expires_at,
      ttl_seconds: a.ttl_seconds,
      abort_on_failure: a.abort_on_failure,
      steps: a.steps,
    };
    const plan = shouldUseSignerd()
      ? await signerdCall('plan.create', { plan: planSpec })
      : createPlan(planSpec);
    return formatPlanSummary(plan);
  }
  if (action === 'run') {
    const pid = String((a && a.plan_id) || '').trim();
    if (!pid) throw new Error('plan_userops action "run" requires plan_id.');
    if (shouldUseSignerd()) {
      const res = await signerdCall('plan.run', {
        plan_id: pid,
        chain: a.chain,
        rpc: a.rpc,
        alchemy: a.alchemy,
        eoa: a.eoa,
        live: a.live === true,
        signer: a.signer,
        gasPayer: a.gas_payer,
      });
      return formatPlanSummary(res.plan);
    }
    const snap = getPlan(pid);
    if (!snap) throw new Error(`Plan ${pid} not found.`);
    const chain = normChain(a.chain ?? snap.chain_id);
    return withChain(chain, a, async (s) => {
      const res = await runPlan(pid, {
        live: a.live === true,
        signer: a.signer,
        gasPayer: a.gas_payer,
        eoa: a.eoa,
        exclusiveRpc: s.custom,
      });
      return formatPlanSummary(res.plan);
    });
  }
  if (action === 'abort') {
    const pid = String((a && a.plan_id) || '').trim();
    if (!pid) throw new Error('plan_userops action "abort" requires plan_id.');
    const plan = shouldUseSignerd()
      ? await signerdCall('plan.abort', { plan_id: pid, reason: a.reason })
      : abortPlan(pid, { reason: a.reason });
    return formatPlanSummary(plan);
  }
  throw new Error('plan_userops action must be create, run, or abort.');
}

async function planStatusTool(a) {
  rejectSecrets(a);
  if (a && a.plan_id) {
    const plan = shouldUseSignerd()
      ? await signerdCall('plan.get', { plan_id: a.plan_id })
      : getPlan(a.plan_id);
    if (!plan) throw new Error(`Plan ${a.plan_id} not found.`);
    return formatPlanSummary(plan);
  }
  const plans = shouldUseSignerd()
    ? await signerdCall('plan.list', { status: (a && a.status) || '' })
    : listPlans({ status: (a && a.status) || '' });
  if (!plans.length) return 'No DAG execution plans found.';
  return plans
    .map(
      (p) =>
        `${p.plan_id}  ${String(p.status).padEnd(9)}  chain=${p.chain_id}  steps=${(p.steps || []).length}  hash=${p.plan_hash}`,
    )
    .join('\n');
}

const CHAIN_SCHEMA = {
  anyOf: [
    { type: 'integer', enum: [1, 8453, 42161, 10, 137] },
    {
      type: 'string',
      enum: [
        'ethereum',
        'base',
        'arbitrum',
        'arb',
        'arbitrum-one',
        'optimism',
        'op',
        'polygon',
        'matic',
        'pol',
        'eth',
        'mainnet',
        '1',
        '8453',
        '42161',
        '10',
        '137',
      ],
    },
  ],
  description: 'Ethereum (1), Base (8453), Arbitrum (42161), Optimism (10), or Polygon (137).',
};
const ACCOUNT_VERSION_SCHEMA = {
  type: 'string',
  enum: ACCOUNT_VERSIONS,
  description: 'Account abstraction adapter version: "kernel-v2" (default, Kernel 0.2.x / EntryPoint v0.6) or "erc7579-v07" (Kernel v3 / ERC-7579 / EntryPoint v0.7).',
};
const RPC_SCHEMA = {
  type: 'string',
  description:
    'Optional custom RPC URL. When set it is the only URL used — no public fall-through (a dead local fork must not land on live L1). When omitted, an Alchemy key (argument or ALCHEMY_API_KEY) is exclusive JSON-RPC; else the pinned public snapshot is walked.',
};
const ALCH_SCHEMA = {
  type: 'string',
  description:
    'Optional Alchemy API key (or https://…g.alchemy.com/v2/… URL). Exclusive node for this chain plus Portfolio tokens (USD) and Transfers history. Ignored when rpc is set. Defaults to env ALCHEMY_API_KEY.',
};
const ACCOUNT_SCHEMA = {
  type: 'string',
  description: 'Kernel smart account address (0x…). Pass this or eoa.',
};
const EOA_SCHEMA = {
  type: 'string',
  description: 'Owner EOA (0x…). The Kernel is derived at index 0 when account is not passed.',
};
const INTENT_SCHEMA = {
  type: 'object',
  description:
    'Optional structured intent binding ({ reason, expectedOutflows, expectedApprovals, expectedRecipients, maxSlippageBps }). Bound to userOpHash and verified against simulated state diffs before signing/submitting.',
};

export const TOOLS = [
  {
    name: 'resolve_account',
    description:
      'Resolve the smart account for an owner EOA on Ethereum, Base, Arbitrum, Optimism, or Polygon. Defaults to Kernel 0.2.x / EntryPoint v0.6; pass account_version: "erc7579-v07" for ERC-7579 / EntryPoint v0.7.',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['eoa', 'chain'],
      properties: {
        eoa: { ...EOA_SCHEMA, description: 'Owner EOA (0x…).' },
        account: ACCOUNT_SCHEMA,
        chain: CHAIN_SCHEMA,
        account_version: ACCOUNT_VERSION_SCHEMA,
        rpc: RPC_SCHEMA,
        alchemy: ALCH_SCHEMA,
      },
    },
  },
  {
    name: 'get_balances',
    description:
      'Read the Kernel account’s native ETH, EntryPoint v0.6 deposit, and ERC-20 balanceOf for pasted token addresses or the chain’s pinned majors. State at head over public RPC — no indexer, no prices.',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['chain'],
      properties: {
        account: ACCOUNT_SCHEMA,
        eoa: EOA_SCHEMA,
        chain: CHAIN_SCHEMA,
        rpc: RPC_SCHEMA,
        alchemy: ALCH_SCHEMA,
        tokens: {
          type: 'array',
          items: { type: 'string' },
          description: 'ERC-20 addresses to read. Omit to probe the pinned majors (nonzero only).',
        },
      },
    },
  },
  {
    name: 'list_tokens',
    description:
      'Token holdings of the Kernel account. With an Alchemy key: Portfolio API (balances, metadata, USD). Else: majors balanceOf plus optional Transfer-in walk. A clipped walk never claims empty.',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['chain'],
      properties: {
        account: ACCOUNT_SCHEMA,
        eoa: EOA_SCHEMA,
        chain: CHAIN_SCHEMA,
        rpc: RPC_SCHEMA,
        alchemy: ALCH_SCHEMA,
        tokens: { type: 'array', items: { type: 'string' }, description: 'Extra ERC-20 contract addresses to include.' },
        walk: {
          type: 'boolean',
          description: 'Page ERC-20 Transfer-in logs toward account birth (budgeted on public RPC; deeper on a custom/archive RPC). Ignored when Alchemy Portfolio succeeds.',
        },
        fromBlock: { type: 'integer', description: 'Optional walk floor (e.g. a known birth block).' },
        dust: { type: 'boolean', description: 'When using Alchemy, hide unpriced or sub-$1 tokens (default true).' },
      },
    },
  },
  {
    name: 'get_activity',
    description:
      'Recent account activity. With an Alchemy key: alchemy_getAssetTransfers (ETH in/out including calldata, ERC-20). Else public eth_getLogs. Newest first, cap 256.',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['chain'],
      properties: {
        account: ACCOUNT_SCHEMA,
        eoa: EOA_SCHEMA,
        chain: CHAIN_SCHEMA,
        rpc: RPC_SCHEMA,
        alchemy: ALCH_SCHEMA,
        fromBlock: { type: 'integer', description: 'Explicit range start. Default: the recent ~120000-block window.' },
        toBlock: { type: 'integer', description: 'Explicit range end. Default: head.' },
        limit: { type: 'integer', description: 'Max rows, newest first (default 64, cap 256).' },
      },
    },
  },
  {
    name: 'prepare_userop',
    description:
      'Build an unsigned UserOp v0.6 from the Kernel: asset send helpers (eth / token / deposit) and/or arbitrary calls [{ to, value, data }] — one leg is Kernel execute, several are executeBatch. Prefund, userOpHash, optional eth_call. Next: sign_userop → submit_userop.',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['eoa', 'chain'],
      properties: {
        eoa: { ...EOA_SCHEMA, description: 'Owner EOA (0x…) — resolves the account and is the handleOps sender.' },
        account: ACCOUNT_SCHEMA,
        chain: CHAIN_SCHEMA,
        account_version: ACCOUNT_VERSION_SCHEMA,
        rpc: RPC_SCHEMA,
        alchemy: ALCH_SCHEMA,
        to: { type: 'string', description: 'Destination for asset sends. Defaults to the owner EOA.' },
        assets: {
          type: 'array',
          minItems: 1,
          items: {
            type: 'object',
            additionalProperties: false,
            required: ['kind', 'amount'],
            properties: {
              kind: {
                type: 'string',
                enum: ['eth', 'token', 'deposit'],
                description: "'eth' native, 'token' ERC-20 (token address required), 'deposit' EntryPoint deposit withdrawTo.",
              },
              token: { type: 'string', description: 'ERC-20 contract address when kind is token.' },
              amount: {
                type: 'string',
                description: "Decimal amount, or 'max' (native/deposit keep the prefund reserve).",
              },
            },
          },
          description: 'Send helpers. Optional if calls is passed; both combine into one UserOp.',
        },
        calls: {
          type: 'array',
          minItems: 1,
          items: {
            type: 'object',
            additionalProperties: false,
            required: ['to'],
            properties: {
              to: { type: 'string', description: 'Call target (0x…).' },
              value: { type: 'string', description: "Native ETH value: decimal string ('0.01') or 0x hex wei. Default 0." },
              data: { type: 'string', description: '0x calldata. Default 0x.' },
            },
          },
          description: 'Arbitrary Kernel calls (any contract, any calldata). Optional if assets is passed.',
        },
        simulate: {
          type: 'boolean',
          description:
            'eth_call handleOps with a placeholder signature (default true). Stopping at the signature check (AA23/AA24) means ready to sign. Never broadcasts.',
        },
        paymasterAndData: {
          type: 'string',
          description:
            'Optional ERC-4337 paymasterAndData (0x-hex). Off by default (direct EOA handleOps is default); only permitted when paymaster_policy.enabled is true and the paymaster is allowlisted in policy.json.',
        },
        intent: INTENT_SCHEMA,
      },
    },
  },
  {
    name: 'explain_userop',
    description:
      'Decode a UserOperation v0.6 draft or pasted callData against Kernel 0.2.x: execute/executeBatch legs (native ETH, ERC-20 transfer, EntryPoint withdrawTo), gas fields, prefund, signature mode, and what AA21/AA23/AA24 mean.',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        userOp: { description: 'UserOperation v0.6 or PackedUserOperation v0.7 object or JSON string.' },
        callData: { type: 'string', description: 'Raw callData hex when no full UserOp is at hand.' },
        chain: { ...CHAIN_SCHEMA, description: 'Optional — enriches ERC-20 legs with on-chain symbol/decimals.' },
        account_version: ACCOUNT_VERSION_SCHEMA,
        rpc: RPC_SCHEMA,
        alchemy: ALCH_SCHEMA,
      },
    },
  },
  {
    name: 'wallet_url',
    description:
      'The browser wallet URL (hosted freeze, plus local dist). Humans connect there to create the account. Agents can also sign/submit through this MCP under policy.',
    inputSchema: { type: 'object', additionalProperties: false, properties: {} },
  },
  {
    name: 'keystore',
    description:
      'Owner and relayer ECDSA keystores: status, unlock (BLACKSMITH_KEYSTORE_PASS_FILE / BLACKSMITH_RELAYER_PASS_FILE, mode 0600), lock. Pass role "relayer" to unlock/lock the dedicated outer handleOps gas-payer keystore without touching the owner key. Passphrase is never an env var or tool argument. Import with node mcp/keystore-cli.mjs.',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        action: { type: 'string', enum: ['status', 'unlock', 'lock'], description: 'Default status.' },
        role: { type: 'string', enum: ['owner', 'relayer'], description: 'Keystore role (default owner; lock defaults to all).' },
      },
    },
  },
  {
    name: 'session',
    description:
      'Kernel v2 session keys (EntryPoint v0.6 session-key validator). status / create (bounded default TTL) / unlock / enable (one-time owner sudo enable-mode UserOp) / revoke / reconcile (compare local keys against on-chain SessionKeyValidator state). Private keys never returned. Preferred signer for agents when permissions cover the call.',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        action: { type: 'string', enum: ['status', 'create', 'unlock', 'enable', 'revoke', 'reconcile', 'tombstones'] },
        session: { type: 'string', description: 'Session key address for unlock/enable/revoke.' },
        account: ACCOUNT_SCHEMA,
        eoa: EOA_SCHEMA,
        chain: CHAIN_SCHEMA,
        rpc: RPC_SCHEMA,
        alchemy: ALCH_SCHEMA,
        extra_sessions: {
          type: 'array',
          items: { type: 'string' },
          description: 'Additional session key addresses to inspect on-chain during reconcile (catches orphaned keys absent from sessions.json).',
        },
        targets: { type: 'array', items: { type: 'string' }, description: 'MCP-side target allowlist.' },
        selectors: { type: 'array', items: { type: 'string' } },
        from_policy: {
          type: 'boolean',
          description: 'Compile on-chain SessionKeyValidator ParamRule[] and ExecutionRule leaves directly from policy.json.',
        },
        value_limit: { type: 'string' },
        valid_until: { type: 'integer' },
        ttl_seconds: { type: 'integer', description: 'Session TTL in seconds (bounded by policy max_session_ttl_seconds).' },
        perpetual: { type: 'boolean', description: 'Explicit opt-in for perpetual session expiry (requires allow_perpetual_session: true in policy.json).' },
        unrestricted: { type: 'boolean' },
      },
    },
  },
  {
    name: 'sign_userop',
    description:
      'Sign a UserOp v0.6: session key when unlocked and permissions cover the call, else owner sudo if unlocked. The signature stays in this process. submit_userop uses the userOpHash. Never prints private keys.',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['userOp', 'chain'],
      properties: {
        userOp: { description: 'UserOperation object or JSON from prepare_userop.' },
        chain: CHAIN_SCHEMA,
        rpc: RPC_SCHEMA,
        alchemy: ALCH_SCHEMA,
        signer: { type: 'string', enum: ['auto', 'session', 'owner'] },
        intent: INTENT_SCHEMA,
        summary_hash: {
          type: 'string',
          description: 'Optional SHA-256 WYSIWYS summaryHash to verify before signing (fails closed on mismatch).',
        },
        delegation: {
          description: 'Optional sub-agent delegation ID (dlg_...), token object, or full delegation chain array to enforce monotonic attenuation.',
        },
      },
    },
  },
  {
    name: 'submit_userop',
    description:
      'eth_call EntryPoint.handleOps, then optionally broadcast. dry_run is the default; live requires live: true, an exclusive RPC (rpc or Alchemy, not the public snapshot), policy.json, empty initCode/paymasterAndData, matching chainId, and a prior successful dry-run of the same userOpHash when require_dry_run_first. Session-signed ops prefer the unlocked relayer keystore for outer tx gas without requiring the owner keystore; owner-signed ops default to the owner keystore. No bundler. Aborts if the account nonce changed.',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['userOp', 'chain'],
      properties: {
        userOp: { description: 'Signed UserOperation.' },
        chain: CHAIN_SCHEMA,
        rpc: RPC_SCHEMA,
        alchemy: ALCH_SCHEMA,
        eoa: EOA_SCHEMA,
        live: { type: 'boolean', description: 'Must be true to broadcast. Default false (dry_run).' },
        dry_run: { type: 'boolean' },
        gas_payer: {
          type: 'string',
          enum: ['auto', 'relayer', 'owner'],
          description: 'Outer handleOps gas payer (default auto: relayer for session-signed ops when unlocked, else owner).',
        },
        intent: INTENT_SCHEMA,
        summary_hash: {
          type: 'string',
          description: 'Optional SHA-256 WYSIWYS summaryHash to verify before live broadcast (fails closed on mismatch).',
        },
        delegation: {
          description: 'Optional sub-agent delegation ID (dlg_...), token object, or full delegation chain array to enforce monotonic attenuation.',
        },
      },
    },
  },
  {
    name: 'plan_userops',
    description:
      'Create, execute/resume, or abort a sequential multi-step DAG execution plan with per-step precondition guards, aggregate Policy v2 pre-flight across all steps, abort-on-failure semantics, and tamper-proof WYSIWYS summaryHash binding.',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        action: { type: 'string', enum: ['create', 'run', 'abort'], description: 'Default create.' },
        plan_id: { type: 'string', description: 'Plan ID (plan_...) for run or abort.' },
        chain: CHAIN_SCHEMA,
        account: ACCOUNT_SCHEMA,
        eoa: EOA_SCHEMA,
        rpc: RPC_SCHEMA,
        alchemy: ALCH_SCHEMA,
        steps: {
          type: 'array',
          description: 'Declarative DAG steps [{ step_id, depends_on, user_op, preconditions, description }].',
        },
        expires_at: { type: 'integer', description: 'Unix ms deadline for the plan.' },
        ttl_seconds: { type: 'integer', description: 'Plan TTL in seconds (default 3600).' },
        abort_on_failure: { type: 'boolean', description: 'Abort all remaining steps on any step failure (default true).' },
        live: { type: 'boolean', description: 'For run: true to broadcast live; default false (dry-run).' },
        signer: { type: 'string', enum: ['auto', 'session', 'owner'] },
        gas_payer: { type: 'string', enum: ['auto', 'relayer', 'owner'] },
        reason: { type: 'string', description: 'Reason for abort.' },
      },
    },
  },
  {
    name: 'plan_status',
    description: 'Inspect one persisted DAG execution plan by plan_id, or list plans filtered by status.',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        plan_id: { type: 'string', description: 'Plan ID (plan_...) to inspect.' },
        status: {
          type: 'string',
          enum: ['created', 'running', 'paused', 'completed', 'aborted', 'failed'],
          description: 'Optional status filter when listing plans.',
        },
      },
    },
  },
  {
    name: 'delegation',
    description:
      'Monotonic UCAN/Macaroon-style sub-agent capability delegation: mint a strictly narrower signed capability token, verify a delegation chain back to the owner-signed root policy, list delegations, or revoke a delegation tombstone.',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        action: { type: 'string', enum: ['mint', 'verify', 'list', 'revoke'], description: 'Default list.' },
        delegate: { type: 'string', description: 'Child sub-agent address (0x + 40 hex) for mint or list filter.' },
        issuer: { type: 'string', description: 'Optional issuer address filter for list.' },
        caveats: {
          type: 'object',
          description: 'Monotonic attenuation caveats { max_native_wei, max_erc20, allow_recipients, contracts, windows, gas_limits, require_approval_above }.',
        },
        ttl_seconds: { type: 'integer', description: 'Delegation TTL in seconds for mint (default 3600).' },
        valid_after: { type: 'integer', description: 'Optional Unix seconds start time.' },
        valid_until: { type: 'integer', description: 'Optional Unix seconds expiry time.' },
        max_depth: { type: 'integer', description: 'Remaining sub-delegation hops allowed (0-4, default 0).' },
        parent_id: { type: 'string', description: 'Parent delegation ID or token_hash when minting a child hop.' },
        parent_chain: { description: 'Optional explicit parent delegation token or chain array.' },
        account: ACCOUNT_SCHEMA,
        chain: CHAIN_SCHEMA,
        id: { type: 'string', description: 'Delegation ID (dlg_...) or token_hash for verify/revoke.' },
        chain_tokens: { description: 'Explicit delegation chain array for verify.' },
        reason: { type: 'string', description: 'Reason for revoke.' },
      },
    },
  },
  {
    name: 'freeze_all',
    description:
      'One-click cross-chain emergency Freeze-All: atomically trips the local circuit breaker across root & namespaces, locks keystores, tombstones all active session keys, revokes active delegations, bumps the revocation epoch, and produces per-chain bumpEpoch/pause/disable revocation payloads across Ethereum, Base, Arbitrum, Optimism, and Polygon.',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        reason: { type: 'string', description: 'Reason for emergency freeze.' },
        account: ACCOUNT_SCHEMA,
        chains: {
          type: 'array',
          items: { type: ['integer', 'string'] },
          description: 'Optional subset of chain IDs/names; defaults to all configured chains [1, 8453, 42161, 10, 137].',
        },
        validator: { type: 'string', description: 'Optional ERC-7579 BlacksmithSessionValidator address.' },
        spend_hook: { type: 'string', description: 'Optional ERC-7579 BlacksmithSpendHook address.' },
        extra_sessions: {
          type: 'array',
          items: { type: 'string' },
          description: 'Additional session key addresses to tombstone and draft disable() payloads for.',
        },
        keep_sessions: { type: 'boolean', description: 'Keep local session files while tombstoning keys (default false).' },
      },
    },
  },
  {
    name: 'telemetry',
    description:
      'Inspect structured OpenTelemetry-compatible telemetry spans, counters, latency histograms, and OTLP JSON export (with all secrets redacted).',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        action: { type: 'string', enum: ['metrics', 'list', 'export'], description: 'Default metrics.' },
        name: { type: 'string', description: 'Optional span/metric name filter for list.' },
        record_type: { type: 'string', enum: ['span', 'metric'], description: 'Optional record type filter for list.' },
        since_ms: { type: 'integer', description: 'Optional lower timestamp bound (ms since epoch).' },
        limit: { type: 'integer', description: 'Maximum records to return (default 100).' },
      },
    },
  },
  {
    name: 'safety_attestation',
    description:
      'Generate or offline-verify a verifiable JSON Safety Attestation Bundle (policy hash, policy.json.sig v2 integrity manifest, audit chain head, circuit breaker state, tombstones count, and V1 freeze pin).',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        action: { type: 'string', enum: ['generate', 'verify'], description: 'Default generate.' },
        include_file_hashes: { type: 'boolean', description: 'Include per-file SHA-256 map in generated bundle (default true).' },
        bundle: { type: 'object', description: 'Safety Attestation Bundle JSON object to verify (when action is verify).' },
        expected_owner: { type: 'string', description: 'Optional expected owner address for signed bundle verification.' },
        require_armed: { type: 'boolean', description: 'Require circuit breaker ARMED during verify.' },
        require_signed: { type: 'boolean', description: 'Require owner signature on bundle during verify.' },
      },
    },
  },
  ...PQ_TOOLS,
];

async function delegationTool(a = {}) {
  rejectSecrets(a);
  const action = String(a.action || 'list').toLowerCase();
  if (action === 'list') {
    const items = shouldUseSignerd()
      ? await signerdCall('delegation.list', { delegate: a.delegate, issuer: a.issuer })
      : listDelegations({ delegate: a.delegate || '', issuer: a.issuer || '' });
    if (!items.length) return 'No delegations found.';
    return items
      .map(
        (d) =>
          `${d.id} depth=${d.depth} max_depth=${d.max_depth} issuer=${d.issuer} delegate=${d.delegate} until=${d.valid_until}${d.revoked ? ' [REVOKED]' : ''}`,
      )
      .join('\n');
  }
  if (action === 'mint') {
    const chainId = a.chain != null ? normChain(a.chain) : null;
    if (shouldUseSignerd()) {
      const tok = await signerdCall('delegation.mint', {
        delegate: a.delegate,
        caveats: a.caveats || {},
        ttl_seconds: a.ttl_seconds,
        valid_after: a.valid_after,
        valid_until: a.valid_until,
        max_depth: a.max_depth,
        parent_id: a.parent_id,
        parent_chain: a.parent_chain,
        account: a.account,
        chain_id: chainId,
      });
      return `Minted delegation ${tok.id} (via signerd).\n${JSON.stringify(tok, null, 2)}`;
    }
    const pol = loadPolicy();
    if (pol.missing) throw new Error('policy: policy.json is required before minting a delegation.');
    const nowMs = Date.now();
    const nowSec = Math.floor(nowMs / 1000);
    const va = a.valid_after != null ? Number(a.valid_after) : nowSec;
    const vu = a.valid_until != null ? Number(a.valid_until) : va + Number(a.ttl_seconds || 3600);
    const epoch = getRevocationEpoch({ account: a.account || '' });
    let tok;
    const parentRef = a.parent_chain || a.parent_id || null;
    if (parentRef) {
      const parentRes = verifyDelegationChain(parentRef, {
        policy: pol,
        expectedOwner: pol.policySigner || '',
        now: nowMs,
        account: a.account || '',
        chainId,
      });
      const sess = unlockedSession();
      if (!sess) throw new Error('Unlock the parent session key before minting a sub-delegation.');
      tok = withUnlockedSession((file, pw) =>
        mintDelegationToken({
          issuer: sess.address,
          delegate: a.delegate,
          caveats: a.caveats || {},
          validAfter: va,
          validUntil: vu,
          maxDepth: a.max_depth != null ? Number(a.max_depth) : 0,
          parentToken: parentRes.leaf,
          parentPolicy: parentRes.effectivePolicy,
          account: a.account || '',
          chainId,
          epoch: Math.max(epoch, Number(sess.epoch || 0)),
          keystoreFile: file,
          passwordFile: pw,
          now: nowMs,
        }),
      );
    } else {
      requireUnlockedOwner();
      const owner = unlockedOwner();
      tok = withPasswordFile((pw) =>
        mintDelegationToken({
          issuer: owner.address,
          delegate: a.delegate,
          caveats: a.caveats || {},
          validAfter: va,
          validUntil: vu,
          maxDepth: a.max_depth != null ? Number(a.max_depth) : 0,
          rootPolicyHash: pol.policyHash,
          parentPolicy: pol,
          account: a.account || '',
          chainId,
          epoch,
          keystoreFile: keystorePath(),
          passwordFile: pw,
          now: nowMs,
        }),
      );
    }
    saveDelegation(tok);
    return `Minted delegation ${tok.id}.\n${JSON.stringify(tok, null, 2)}`;
  }
  if (action === 'verify') {
    const ref = a.chain_tokens || a.id;
    const chainId = a.chain != null ? normChain(a.chain) : null;
    const res = shouldUseSignerd()
      ? await signerdCall('delegation.verify', { chain: ref, account: a.account, chain_id: chainId })
      : (() => {
          const pol = loadPolicy();
          const v = verifyDelegationChain(ref, {
            policy: pol,
            expectedOwner: pol.policySigner || '',
            account: a.account || '',
            chainId,
          });
          return { ok: true, depth: v.depth, leaf: v.leaf, delegates: v.delegates, tokenHashes: v.tokenHashes };
        })();
    return `Delegation verified (depth=${res.depth}, leaf=${res.leaf.id}, delegate=${res.leaf.delegate}).`;
  }
  if (action === 'revoke') {
    const ref = a.id;
    if (!ref) throw new Error('delegation action "revoke" requires id.');
    const rec = shouldUseSignerd()
      ? await signerdCall('delegation.revoke', { id: ref, reason: a.reason })
      : revokeDelegation(ref, { reason: a.reason || 'manual_revoke' });
    return `Revoked delegation ${rec.token_id || rec.token_hash} (seq ${rec.seq}).`;
  }
  throw new Error('delegation action must be mint, verify, list, or revoke.');
}

async function freezeAllTool(a = {}) {
  rejectSecrets(a);
  const payload = {
    reason: a.reason || 'Cross-chain Freeze-All triggered via MCP tool',
    account: a.account || '',
    chains: Array.isArray(a.chains) && a.chains.length ? a.chains : undefined,
    validator: a.validator || '',
    spendHook: a.spend_hook || '',
    extraSessions: Array.isArray(a.extra_sessions) ? a.extra_sessions : [],
    keepSessions: Boolean(a.keep_sessions),
  };
  const res = shouldUseSignerd()
    ? await signerdCall('freeze.all', payload)
    : await executeFreezeAll(payload);
  return JSON.stringify(res, null, 2);
}

async function telemetryTool(a = {}) {
  rejectSecrets(a);
  const action = String(a.action || 'metrics').toLowerCase();
  if (action === 'metrics') {
    const snap = shouldUseSignerd()
      ? await signerdCall('telemetry.metrics', {})
      : getMetricsSnapshot();
    return JSON.stringify(snap, null, 2);
  }
  if (action === 'list') {
    const list = shouldUseSignerd()
      ? await signerdCall('telemetry.list', {
          name: a.name || '',
          recordType: a.record_type || '',
          sinceMs: a.since_ms,
          limit: a.limit || 100,
        })
      : readTelemetry({
          name: a.name || '',
          recordType: a.record_type || '',
          sinceMs: a.since_ms,
          limit: a.limit || 100,
        });
    return JSON.stringify(list, null, 2);
  }
  if (action === 'export') {
    const otlp = shouldUseSignerd()
      ? await signerdCall('telemetry.export', { sinceMs: a.since_ms, limit: a.limit || 500 })
      : exportOtlpJson({ sinceMs: a.since_ms, limit: a.limit || 500 });
    return JSON.stringify(otlp, null, 2);
  }
  throw new Error('telemetry action must be metrics, list, or export.');
}

async function safetyAttestationTool(a = {}) {
  rejectSecrets(a);
  const action = String(a.action || 'generate').toLowerCase();
  if (action === 'generate') {
    const bundle = shouldUseSignerd()
      ? await signerdCall('attestation.generate', {
          includeFileHashes: a.include_file_hashes !== false,
        })
      : generateSafetyAttestation({
          includeFileHashes: a.include_file_hashes !== false,
        });
    return JSON.stringify(bundle, null, 2);
  }
  if (action === 'verify') {
    if (!a.bundle || typeof a.bundle !== 'object') {
      throw new Error('safety_attestation verify requires a bundle object.');
    }
    const res = verifySafetyAttestation(a.bundle, {
      expectedOwner: a.expected_owner || '',
      requireArmed: Boolean(a.require_armed),
      requireSignedBundle: Boolean(a.require_signed),
    });
    return JSON.stringify(res, null, 2);
  }
  throw new Error('safety_attestation action must be generate or verify.');
}
const PQ_HANDLERS = createPqHandlers(withChain);

const HANDLERS = {
  resolve_account: resolveAccount,
  get_balances: getBalances,
  list_tokens: listTokens,
  get_activity: getActivity,
  prepare_userop: prepareUserOp,
  explain_userop: explainUserOp,
  wallet_url: walletUrl,
  keystore: keystoreTool,
  session: sessionTool,
  sign_userop: signUserOpTool,
  submit_userop: submitUserOpTool,
  plan_userops: planUserOpsTool,
  plan_status: planStatusTool,
  delegation: delegationTool,
  freeze_all: freezeAllTool,
  telemetry: telemetryTool,
  safety_attestation: safetyAttestationTool,
  ...PQ_HANDLERS,
};

export function getTools(profile) {
  return toolsForProfile(TOOLS, profile);
}

export async function callTool(name, args, opts = {}) {
  const fn = HANDLERS[name];
  if (!fn) {
    const e = new Error(`Unknown tool: ${name}`);
    e.code = -32602;
    throw e;
  }
  const profile = resolveProfile(opts.profile);
  const scopedArgs = enforceProfile(profile, name, args || {});
  const span = startSpan('tool.call', {
    kind: 'SERVER',
    attributes: { tool: name, profile },
  });
  try {
    const result = await fn(scopedArgs);
    span.end({ status: 'OK' });
    return result;
  } catch (err) {
    span.end({ status: 'ERROR', message: (err && err.message) || String(err) });
    throw err;
  }
}
