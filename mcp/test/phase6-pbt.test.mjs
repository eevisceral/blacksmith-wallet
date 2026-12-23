import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  encodeExecute,
  encodeExecuteBatch,
  encodeTransfer,
  encodeWithdrawTo,
  requiredPrefund,
} from '../../onchain-ui/kernel.mjs';
import { keccak256 } from '../eth-crypto.mjs';
import {
  policyEvaluate,
  reserveSpend,
  resolveNamespacePolicy,
} from '../policy.mjs';
import { parsePolicyDocument } from '../policy-schema.mjs';
import {
  APPROVE_SEL,
  INCREASE_SEL,
  PERMIT_SEL,
  TRANSFER_FROM_SEL,
  decodeCallData,
  decodeKnownInnerCall,
} from '../tools-decode.mjs';
import {
  OPERATION,
  PARAM_CONDITION,
  encodePermission,
  merkle,
  permissionLeaf,
  permissionMatchesCall,
} from '../session-merkle.mjs';
import { createPrng, forAll, parseSeed, resolvePbtConfig } from './pbt.mjs';

const SENDER = '0x2222222222222222222222222222222222222222';
const RECIPIENTS = [
  '0xd8da6bf26964af9d7eed9e03e53415d37aa96045',
  '0x3333333333333333333333333333333333333333',
  '0x4444444444444444444444444444444444444444',
  '0x5555555555555555555555555555555555555555',
];
const TOKENS = [
  '0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48',
  '0x6b175474e89094c44da98b954eedeac495271d0f',
  '0xdac17f958d2ee523a2206206994597c13d831ec7',
];
const ROUTER = '0x7777777777777777777777777777777777777777';
const CUSTOM_SEL = '12345678';
const SEVERITY = { ALLOW: 0, APPROVE: 1, DENY: 2 };
const MAX_U48 = (1n << 48n) - 1n;
const MAX_U256 = (1n << 256n) - 1n;

const word = (n) => BigInt(n).toString(16).padStart(64, '0');
const addrWord = (a) => String(a).replace(/^0x/i, '').toLowerCase().padStart(64, '0');

function encodeApprove(spender, amount) {
  return '0x' + APPROVE_SEL + addrWord(spender) + word(amount);
}

function encodeIncreaseAllowance(spender, amount) {
  return '0x' + INCREASE_SEL + addrWord(spender) + word(amount);
}

function encodeTransferFrom(from, to, amount) {
  return '0x' + TRANSFER_FROM_SEL + addrWord(from) + addrWord(to) + word(amount);
}

function encodePermit(owner, spender, value, deadline, v, r, s) {
  return (
    '0x' +
    PERMIT_SEL +
    addrWord(owner) +
    addrWord(spender) +
    word(value) +
    word(deadline) +
    word(v) +
    r.replace(/^0x/, '').padStart(64, '0') +
    s.replace(/^0x/, '').padStart(64, '0')
  );
}

function makeOp(callData, rng) {
  const callGasLimit = rng.bigint(21_000n, 300_000n);
  const verificationGasLimit = rng.bigint(50_000n, 200_000n);
  const preVerificationGas = rng.bigint(21_000n, 80_000n);
  const maxPriorityFeePerGas = rng.bigint(1n, 5_000_000_000n);
  const maxFeePerGas = maxPriorityFeePerGas + rng.bigint(0n, 50_000_000_000n);
  return {
    sender: SENDER,
    nonce: '0x0',
    initCode: '0x',
    callData,
    callGasLimit: '0x' + callGasLimit.toString(16),
    verificationGasLimit: '0x' + verificationGasLimit.toString(16),
    preVerificationGas: '0x' + preVerificationGas.toString(16),
    maxFeePerGas: '0x' + maxFeePerGas.toString(16),
    maxPriorityFeePerGas: '0x' + maxPriorityFeePerGas.toString(16),
    paymasterAndData: '0x',
    signature: '0x00000000' + '11'.repeat(65),
  };
}

function randomOp(rng) {
  const kind = rng.pick(['native', 'transfer', 'approve', 'increase', 'withdraw', 'batch', 'custom']);
  const to = rng.pick([...RECIPIENTS, '0x9999999999999999999999999999999999999999']);
  const tok = rng.pick(TOKENS);

  if (kind === 'native') {
    const val = rng.bigint(0n, 2_000_000_000_000_000_000n);
    return makeOp(encodeExecute(to, val, '0x'), rng);
  }
  if (kind === 'transfer') {
    const amt = rng.bigint(0n, 50_000_000n);
    return makeOp(encodeExecute(tok, 0n, encodeTransfer(to, amt)), rng);
  }
  if (kind === 'approve') {
    const amt = rng.bigint(0n, 50_000_000n);
    return makeOp(encodeExecute(tok, 0n, encodeApprove(to, amt)), rng);
  }
  if (kind === 'increase') {
    const amt = rng.bigint(0n, 50_000_000n);
    return makeOp(encodeExecute(tok, 0n, encodeIncreaseAllowance(to, amt)), rng);
  }
  if (kind === 'withdraw') {
    const amt = rng.bigint(0n, 1_500_000_000_000_000_000n);
    return makeOp(encodeExecute(ROUTER, 0n, encodeWithdrawTo(to, amt)), rng);
  }
  if (kind === 'custom') {
    const val = rng.bigint(0n, 500_000_000_000_000_000n);
    const arg0 = rng.bigint(0n, 1000n);
    return makeOp(encodeExecute(ROUTER, val, '0x' + CUSTOM_SEL + word(arg0)), rng);
  }
  const calls = [
    { to, value: rng.bigint(0n, 500_000_000_000_000_000n), data: '0x' },
    { to: tok, value: 0n, data: encodeTransfer(rng.pick(RECIPIENTS), rng.bigint(0n, 20_000_000n)) },
  ];
  return makeOp(encodeExecuteBatch(calls), rng);
}

function randomPolicyDoc(rng) {
  const allow = rng.subset([...RECIPIENTS, ...TOKENS, ROUTER], { min: 1 });
  const maxNative = rng.bigint(100_000_000_000_000n, 5_000_000_000_000_000_000n);
  const maxErc20 = {};
  for (const tok of rng.subset(TOKENS, { min: 1 })) {
    maxErc20[tok] = rng.bigint(1_000_000n, 100_000_000n).toString();
  }
  const winNative = rng.bigint(50_000_000_000_000n, maxNative);
  const windows = {
    '1h': {
      max_native_wei: winNative.toString(),
      max_erc20: Object.fromEntries(
        Object.entries(maxErc20).map(([k, v]) => [k, rng.bigint(100_000n, BigInt(v)).toString()]),
      ),
    },
  };
  const doc = {
    version: 2,
    max_native_wei: maxNative.toString(),
    max_erc20: maxErc20,
    allow_recipients: allow,
    allow_arbitrary_calls: rng.bool(0.3),
    windows,
    gas_limits: {
      max_fee_per_gas_wei: rng.bigint(10_000_000_000n, 100_000_000_000n).toString(),
      max_priority_fee_per_gas_wei: rng.bigint(1_000_000_000n, 10_000_000_000n).toString(),
      max_prefund_wei: rng.bigint(10_000_000_000_000_000n, 200_000_000_000_000_000n).toString(),
    },
  };
  if (rng.bool(0.6)) {
    doc.require_approval_above = {
      native_wei: rng.bigint(10_000_000_000_000n, maxNative).toString(),
    };
  }
  if (rng.bool(0.6)) {
    doc.contracts = {
      [ROUTER]: {
        selectors: {
          ['0x' + CUSTOM_SEL]: {
            action: rng.pick(['allow', 'approve', 'deny']),
            max_value_wei: rng.bigint(0n, 1_000_000_000_000_000_000n).toString(),
            args: [{ offset: 0, type: 'uint256', op: 'lte', value: rng.bigint(10n, 1000n).toString() }],
          },
        },
      },
    };
  }
  return doc;
}

function tightenPolicyDoc(baseDoc, rng) {
  const next = JSON.parse(JSON.stringify(baseDoc));
  const mutation = rng.pick([
    'lower_max_native',
    'lower_erc20',
    'drop_erc20',
    'remove_allow_recipient',
    'narrow_window',
    'add_strict_window',
    'lower_gas_limits',
    'lower_approval_threshold',
    'tighten_contract_rule',
  ]);

  if (mutation === 'lower_max_native') {
    const cur = BigInt(next.max_native_wei);
    next.max_native_wei = rng.bigint(0n, cur).toString();
  } else if (mutation === 'lower_erc20') {
    const keys = Object.keys(next.max_erc20 || {});
    if (keys.length) {
      const k = rng.pick(keys);
      next.max_erc20[k] = rng.bigint(0n, BigInt(next.max_erc20[k])).toString();
    }
  } else if (mutation === 'drop_erc20') {
    const keys = Object.keys(next.max_erc20 || {});
    if (keys.length) {
      delete next.max_erc20[rng.pick(keys)];
    }
  } else if (mutation === 'remove_allow_recipient') {
    if (next.allow_recipients.length > 0) {
      const idx = rng.int(0, next.allow_recipients.length - 1);
      next.allow_recipients.splice(idx, 1);
    }
  } else if (mutation === 'narrow_window') {
    const w = next.windows['1h'];
    w.max_native_wei = rng.bigint(0n, BigInt(w.max_native_wei)).toString();
    for (const k of Object.keys(w.max_erc20 || {})) {
      w.max_erc20[k] = rng.bigint(0n, BigInt(w.max_erc20[k])).toString();
    }
  } else if (mutation === 'add_strict_window') {
    next.windows['15m'] = {
      max_native_wei: rng.bigint(0n, BigInt(next.windows['1h'].max_native_wei)).toString(),
    };
  } else if (mutation === 'lower_gas_limits') {
    next.gas_limits.max_fee_per_gas_wei = rng.bigint(0n, BigInt(next.gas_limits.max_fee_per_gas_wei)).toString();
    next.gas_limits.max_priority_fee_per_gas_wei = rng
      .bigint(0n, BigInt(next.gas_limits.max_priority_fee_per_gas_wei))
      .toString();
    next.gas_limits.max_prefund_wei = rng.bigint(0n, BigInt(next.gas_limits.max_prefund_wei)).toString();
  } else if (mutation === 'lower_approval_threshold') {
    const cur = next.require_approval_above ? BigInt(next.require_approval_above.native_wei) : BigInt(next.max_native_wei);
    next.require_approval_above = { native_wei: rng.bigint(0n, cur).toString() };
  } else if (mutation === 'tighten_contract_rule') {
    if (next.contracts && next.contracts[ROUTER]) {
      const rule = next.contracts[ROUTER].selectors['0x' + CUSTOM_SEL];
      if (rule.action === 'allow') rule.action = rng.pick(['approve', 'deny']);
      else if (rule.action === 'approve') rule.action = 'deny';
      rule.max_value_wei = rng.bigint(0n, BigInt(rule.max_value_wei)).toString();
    }
  }

  return { next, mutation };
}

function parsePol(doc) {
  const pol = parsePolicyDocument(doc);
  pol.missing = false;
  return pol;
}

function verifySortedMerkleProof(leaf, proof, expectedRoot) {
  let acc = leaf.toLowerCase();
  for (const sib of proof) {
    const s = sib.toLowerCase();
    const left = BigInt(acc) < BigInt(s) ? acc : s;
    const right = BigInt(acc) < BigInt(s) ? s : acc;
    acc = keccak256(Buffer.from(left.slice(2) + right.slice(2), 'hex')).toLowerCase();
  }
  return acc === expectedRoot.toLowerCase();
}

test('PBT harness: deterministic PRNG, env config, and reproducible failure reporting', () => {
  const a = createPrng(0x12345678);
  const b = createPrng(0x12345678);
  const c = createPrng(0x87654321);
  const seqA = Array.from({ length: 32 }, () => a.nextU32());
  const seqB = Array.from({ length: 32 }, () => b.nextU32());
  const seqC = Array.from({ length: 32 }, () => c.nextU32());
  assert.deepEqual(seqA, seqB);
  assert.notDeepEqual(seqA, seqC);
  assert.equal(parseSeed('0xdeadbeef'), 0xdeadbeef);
  assert.equal(resolvePbtConfig({ seed: 42, runs: 10 }).seed, 42);

  assert.throws(
    () =>
      forAll(
        'intentional-failure-check',
        (rng) => ({ x: rng.bigint(0n, 100n) }),
        () => false,
        { seed: 0xabcdef01, runs: 3 },
      ),
    /seed=.*0xabcdef01[\s\S]*Reproduce: BLACKSMITH_PBT_SEED=0xabcdef01[\s\S]*Counterexample:/,
  );
});

test('PBT [Policy Engine v2]: monotonicity under cap tightening, allowlist removal, and window narrowing', () => {
  forAll(
    'policy-v2-monotonicity',
    (rng) => {
      const baseDoc = randomPolicyDoc(rng);
      const { next: tightDoc, mutation } = tightenPolicyDoc(baseDoc, rng);
      const op = randomOp(rng);
      return { baseDoc, tightDoc, mutation, op };
    },
    ({ baseDoc, tightDoc, mutation, op }) => {
      const basePol = parsePol(baseDoc);
      const tightPol = parsePol(tightDoc);
      const baseRes = policyEvaluate(op, basePol);
      const tightRes = policyEvaluate(op, tightPol);

      assert.ok(
        SEVERITY[tightRes.action] >= SEVERITY[baseRes.action],
        `Monotonicity violated under ${mutation}: base=${baseRes.action} (${baseRes.reason}) -> tight=${tightRes.action} (${tightRes.reason})`,
      );
      if (baseRes.action === 'DENY') {
        assert.equal(tightRes.action, 'DENY', `DENY turned into ${tightRes.action} under ${mutation}`);
      }
    },
    { runs: 300 },
  );
});

test('PBT [Policy Engine v2]: rolling window spend conservation across randomized timestamps and amounts', (t) => {
  const prevHome = process.env.BLACKSMITH_HOME;
  const rootTmp = mkdtempSync(join(tmpdir(), 'bs-p6-win-'));
  t.after(() => {
    if (prevHome === undefined) delete process.env.BLACKSMITH_HOME;
    else process.env.BLACKSMITH_HOME = prevHome;
    rmSync(rootTmp, { recursive: true, force: true });
  });

  forAll(
    'rolling-window-conservation',
    (rng, iter) => {
      const winSpec = rng.pick([
        { key: '60s', ms: 60_000 },
        { key: '5m', ms: 300_000 },
        { key: '1h', ms: 3_600_000 },
      ]);
      const winNativeCap = rng.bigint(100_000n, 2_000_000n);
      const lifetimeNativeCap = winNativeCap * rng.bigint(2n, 5n);
      const tok = TOKENS[0];
      const winTokCap = rng.bigint(1_000n, 50_000n);
      const lifetimeTokCap = winTokCap * rng.bigint(2n, 5n);

      const doc = {
        version: 2,
        max_native_wei: lifetimeNativeCap.toString(),
        max_erc20: { [tok]: lifetimeTokCap.toString() },
        allow_recipients: [RECIPIENTS[0], tok],
        windows: {
          [winSpec.key]: {
            max_native_wei: winNativeCap.toString(),
            max_erc20: { [tok]: winTokCap.toString() },
          },
        },
      };

      const startTs = 1_750_000_000_000;
      let cursor = startTs;
      const steps = [];
      const count = rng.int(12, 22);
      for (let i = 0; i < count; i++) {
        // Mix tight bursts, exact window boundary deltas, and jumps past windowMs.
        const dtKind = rng.pick(['burst', 'boundary_in', 'boundary_exact', 'boundary_out', 'jump']);
        if (dtKind === 'burst') cursor += rng.int(0, Math.floor(winSpec.ms / 8));
        else if (dtKind === 'boundary_in') cursor += Math.max(0, winSpec.ms - 1);
        else if (dtKind === 'boundary_exact') cursor += winSpec.ms;
        else if (dtKind === 'boundary_out') cursor += winSpec.ms + 1;
        else cursor += rng.int(Math.floor(winSpec.ms / 4), winSpec.ms * 2);

        const isToken = rng.bool(0.45);
        const amount = isToken
          ? rng.bigint(0n, winTokCap + winTokCap / 2n)
          : rng.bigint(0n, winNativeCap + winNativeCap / 2n);
        const commit = rng.bool(0.7);
        steps.push({ ts: cursor, isToken, amount, commit, idx: i });
      }
      return { iter, doc, winSpec, winNativeCap, lifetimeNativeCap, tok, winTokCap, lifetimeTokCap, steps };
    },
    ({ iter, doc, winSpec, winNativeCap, lifetimeNativeCap, tok, winTokCap, lifetimeTokCap, steps }) => {
      const homeDir = join(rootTmp, `run-${iter}`);
      process.env.BLACKSMITH_HOME = homeDir;
      const pol = parsePol(doc);

      const admitted = [];
      const HOLD_TTL_MS = 15 * 60 * 1000;

      for (const s of steps) {
        const callData = s.isToken
          ? encodeExecute(tok, 0n, encodeTransfer(RECIPIENTS[0], s.amount))
          : encodeExecute(RECIPIENTS[0], s.amount, '0x');
        // Zero gas price so prefund == 0 and native outflow == s.amount cleanly.
        const op = {
          sender: SENDER,
          nonce: '0x' + s.idx.toString(16),
          initCode: '0x',
          callData,
          callGasLimit: '0x5208',
          verificationGasLimit: '0x5208',
          preVerificationGas: '0x5208',
          maxFeePerGas: '0x0',
          maxPriorityFeePerGas: '0x0',
          paymasterAndData: '0x',
          signature: '0x00000000' + '11'.repeat(65),
        };
        const opHash = keccak256(Buffer.from(`p6-win-${iter}-${s.idx}`));
        const err = reserveSpend(op, opHash, pol, s.commit, { now: s.ts, chainId: 1 });

        if (!err) {
          admitted.push({
            ts: s.ts,
            native: s.isToken ? 0n : s.amount,
            token: s.isToken ? s.amount : 0n,
            commit: s.commit,
            opHash,
          });

          // Re-committing the exact same committed opHash must be idempotent (never double-count).
          if (s.commit) {
            const dupErr = reserveSpend(op, opHash, pol, true, { now: s.ts, chainId: 1 });
            assert.equal(dupErr, '', 'idempotent re-commit of same opHash should succeed');
          }

          // Conservation check: sum of active entries in [now - windowMs, now] <= window cap.
          const cutoff = s.ts - winSpec.ms;
          let winNativeSum = 0n;
          let winTokSum = 0n;
          let lifeNativeSum = 0n;
          let lifeTokSum = 0n;
          for (const a of admitted) {
            const active = a.commit || s.ts - a.ts <= HOLD_TTL_MS;
            if (!active) continue;
            lifeNativeSum += a.native;
            lifeTokSum += a.token;
            if (a.ts >= cutoff) {
              winNativeSum += a.native;
              winTokSum += a.token;
            }
          }
          assert.ok(
            winNativeSum <= winNativeCap,
            `Rolling ${winSpec.key} native spend ${winNativeSum} exceeded cap ${winNativeCap}`,
          );
          assert.ok(
            winTokSum <= winTokCap,
            `Rolling ${winSpec.key} ERC-20 spend ${winTokSum} exceeded cap ${winTokCap}`,
          );
          assert.ok(
            lifeNativeSum <= lifetimeNativeCap,
            `Lifetime native spend ${lifeNativeSum} exceeded cap ${lifetimeNativeCap}`,
          );
          assert.ok(
            lifeTokSum <= lifetimeTokCap,
            `Lifetime ERC-20 spend ${lifeTokSum} exceeded cap ${lifetimeTokCap}`,
          );
        }
      }
    },
    { runs: 40 },
  );
});

test('PBT [Policy Engine v2]: namespace attenuation strictly narrows parent ceilings and never bypasses parent', () => {
  const EXTRA_ADDR = '0x8888888888888888888888888888888888888888';
  forAll(
    'namespace-attenuation',
    (rng) => {
      const parentDoc = randomPolicyDoc(rng);
      // Craft adversarial child namespace trying to widen every field (caps, recipients, tokens, gas, contracts, flags).
      const childSpec = {
        max_native_wei: rng.bigint(0n, BigInt(parentDoc.max_native_wei) * 3n).toString(),
        allow_recipients: rng.subset([...RECIPIENTS, ...TOKENS, ROUTER, EXTRA_ADDR], { min: 1 }),
        max_erc20: Object.fromEntries(
          rng.subset([...TOKENS, EXTRA_ADDR], { min: 1 }).map((t) => [t, rng.bigint(0n, 500_000_000n).toString()]),
        ),
        windows: {
          '1h': {
            max_native_wei: rng.bigint(0n, BigInt(parentDoc.max_native_wei) * 2n).toString(),
          },
        },
        gas_limits: {
          max_fee_per_gas_wei: rng.bigint(1_000_000_000n, 300_000_000_000n).toString(),
          max_priority_fee_per_gas_wei: rng.bigint(1_000_000_000n, 30_000_000_000n).toString(),
          max_prefund_wei: rng.bigint(1_000_000_000_000_000n, 500_000_000_000_000_000n).toString(),
        },
        allow_arbitrary_calls: rng.bool(0.5),
        allow_unrestricted_session: rng.bool(0.5),
        require_approval_above: {
          native_wei: rng.bigint(0n, BigInt(parentDoc.max_native_wei) * 2n).toString(),
        },
        contracts: {
          [ROUTER]: {
            selectors: {
              ['0x' + CUSTOM_SEL]: {
                action: rng.pick(['allow', 'approve', 'deny']),
                max_value_wei: rng.bigint(0n, 2_000_000_000_000_000_000n).toString(),
              },
            },
          },
        },
      };
      parentDoc.namespaces = { 'sub-agent': childSpec };
      const ops = Array.from({ length: 4 }, () => randomOp(rng));
      return { parentDoc, ops };
    },
    ({ parentDoc, ops }) => {
      const parentPol = parsePol(parentDoc);
      const childPol = resolveNamespacePolicy(parentPol, 'sub-agent');

      // Structural ceiling invariants.
      assert.ok(childPol.max_native_wei <= parentPol.max_native_wei);
      assert.ok(childPol.gas_limits.max_fee_per_gas_wei <= parentPol.gas_limits.max_fee_per_gas_wei);
      assert.ok(
        childPol.gas_limits.max_priority_fee_per_gas_wei <= parentPol.gas_limits.max_priority_fee_per_gas_wei,
      );
      assert.ok(childPol.gas_limits.max_prefund_wei <= parentPol.gas_limits.max_prefund_wei);
      if (!parentPol.allow_arbitrary_calls) assert.equal(childPol.allow_arbitrary_calls, false);
      if (!parentPol.allow_unrestricted_session) assert.equal(childPol.allow_unrestricted_session, false);
      for (const [tok, cap] of Object.entries(childPol.max_erc20)) {
        assert.ok(parentPol.max_erc20[tok] != null, `child introduced unapproved token ${tok}`);
        assert.ok(cap <= parentPol.max_erc20[tok], `child widened max_erc20[${tok}]`);
      }

      // Semantic attenuation across randomized UserOps.
      for (const op of ops) {
        const parentRes = policyEvaluate(op, parentPol);
        const childRes = policyEvaluate(op, parentPol, { namespace: 'sub-agent' });
        assert.ok(
          SEVERITY[childRes.action] >= SEVERITY[parentRes.action],
          `Namespace widened decision: parent=${parentRes.action} (${parentRes.reason}) -> child=${childRes.action} (${childRes.reason})`,
        );
      }
    },
    { runs: 250 },
  );
});

test('PBT [ABI Fuzzing]: tools-decode.mjs round-trips canonical calldata and strictly rejects mutations', () => {
  // 1. Canonical round-trip for execute & executeBatch.
  forAll(
    'abi-canonical-roundtrip',
    (rng) => {
      const isBatch = rng.bool(0.5);
      const count = isBatch ? rng.int(0, 6) : 1;
      const calls = [];
      for (let i = 0; i < count; i++) {
        calls.push({
          to: rng.address(),
          value: rng.bigint(0n, 10n ** 22n),
          data: rng.hex(rng.int(0, 100)),
        });
      }
      return { isBatch, calls };
    },
    ({ isBatch, calls }) => {
      if (!isBatch) {
        const enc = encodeExecute(calls[0].to, calls[0].value, calls[0].data);
        const dec = decodeCallData(enc);
        assert.equal(dec.kind, 'execute');
        assert.equal(dec.operation, 0);
        assert.equal(dec.calls.length, 1);
        assert.equal(dec.calls[0].to, calls[0].to);
        assert.equal(dec.calls[0].value, calls[0].value);
        assert.equal(dec.calls[0].data, calls[0].data);
      } else {
        const enc = encodeExecuteBatch(calls);
        const dec = decodeCallData(enc);
        assert.equal(dec.kind, 'executeBatch');
        assert.equal(dec.calls.length, calls.length);
        for (let i = 0; i < calls.length; i++) {
          assert.equal(dec.calls[i].to, calls[i].to);
          assert.equal(dec.calls[i].value, calls[i].value);
          assert.equal(dec.calls[i].data, calls[i].data);
        }
      }
    },
    { runs: 200 },
  );

  // 2. Adversarial mutations on canonical execute / executeBatch / inner calls MUST be rejected.
  forAll(
    'abi-mutation-strict-rejection',
    (rng) => {
      const to = rng.address();
      const val = rng.bigint(0n, 10n ** 18n);
      const inner = rng.hex(rng.int(1, 31)); // non-32-byte-aligned so padding exists
      const baseExec = encodeExecute(to, val, inner).slice(2);
      const mutation = rng.pick([
        'truncate_exec',
        'trailing_bytes_exec',
        'dirty_addr_exec',
        'bad_offset_exec',
        'dirty_padding_exec',
        'dirty_transfer_addr',
        'short_transfer',
        'long_transfer',
        'bad_permit_v',
        'oversized_batch_count',
        'excessive_nesting',
      ]);
      return { baseExec, to, val, inner, mutation };
    },
    ({ baseExec, to, mutation }) => {
      if (mutation === 'truncate_exec') {
        const cut = baseExec.slice(0, baseExec.length - 2);
        assert.throws(() => decodeCallData('0x' + cut), Error);
      } else if (mutation === 'trailing_bytes_exec') {
        assert.throws(() => decodeCallData('0x' + baseExec + '00'), Error);
      } else if (mutation === 'dirty_addr_exec') {
        // Byte 0 of execute.to word (right after 8-char selector) set to 0x01.
        const mutated = baseExec.slice(0, 8) + '01' + baseExec.slice(10);
        assert.throws(() => decodeCallData('0x' + mutated), /non-zero upper bits/);
      } else if (mutation === 'bad_offset_exec') {
        // Word 2 (offset at chars 8 + 128..192) changed from 0x80 to 0xa0.
        const mutated = baseExec.slice(0, 136) + word(0xa0) + baseExec.slice(200);
        assert.throws(() => decodeCallData('0x' + mutated), /non-canonical|truncated/);
      } else if (mutation === 'dirty_padding_exec') {
        // Last byte of execute body is padding (inner length 1..31 -> >= 1 pad byte); flip to 0x01.
        const mutated = baseExec.slice(0, baseExec.length - 2) + '01';
        assert.throws(() => decodeCallData('0x' + mutated), /non-zero bytes padding/);
      } else if (mutation === 'dirty_transfer_addr') {
        const t = encodeTransfer(to, 100n).slice(2);
        const mutated = t.slice(0, 8) + 'ff' + t.slice(10);
        assert.throws(() => decodeKnownInnerCall('0x' + mutated), /non-zero upper bits/);
      } else if (mutation === 'short_transfer') {
        const t = encodeTransfer(to, 100n).slice(0, -2);
        assert.throws(() => decodeKnownInnerCall(t), /invalid transfer calldata length/);
      } else if (mutation === 'long_transfer') {
        const t = encodeTransfer(to, 100n) + '00';
        assert.throws(() => decodeKnownInnerCall(t), /invalid transfer calldata length/);
      } else if (mutation === 'bad_permit_v') {
        const p = encodePermit(to, RECIPIENTS[0], 100n, 999999n, 256n, '0x' + '11'.repeat(32), '0x' + '22'.repeat(32));
        assert.throws(() => decodeKnownInnerCall(p), /non-zero upper bits for uint8/);
      } else if (mutation === 'oversized_batch_count') {
        const crafted = '0x34fcd5be' + word(0x20) + word(257n);
        assert.throws(() => decodeCallData(crafted), /exceeds limit/);
      } else if (mutation === 'excessive_nesting') {
        let nested = encodeExecute(to, 0n, '0x');
        for (let d = 0; d < 6; d++) nested = encodeExecute(to, 0n, nested);
        assert.throws(() => decodeKnownInnerCall(nested, 4), /exceeds max depth/);
      }
    },
    { runs: 250 },
  );

  // 3. Arbitrary random byte/string fuzzing never causes unhandled crashes.
  forAll(
    'abi-arbitrary-bytes-no-crash',
    (rng) => {
      const mode = rng.pick(['random_bytes', 'odd_hex', 'garbage_str', 'prefixed_known_sel']);
      if (mode === 'random_bytes') return rng.hex(rng.int(0, 256));
      if (mode === 'odd_hex') return rng.hex(rng.int(0, 64)) + 'a';
      if (mode === 'garbage_str') return '0xzzzz' + rng.hex(4).slice(2);
      const sel = rng.pick(['51945447', '34fcd5be', 'a9059cbb', '095ea7b3', '23b872dd', 'd505accf', '205c2878', '8fc925aa']);
      return '0x' + sel + rng.hex(rng.int(0, 260)).slice(2);
    },
    (raw) => {
      for (const fn of [decodeCallData, decodeKnownInnerCall]) {
        try {
          const out = fn(raw);
          assert.equal(typeof out, 'object');
          assert.equal(typeof out.kind, 'string');
        } catch (err) {
          assert.ok(err instanceof Error, `Expected Error instance, got ${typeof err}`);
          assert.ok(!(err instanceof TypeError), `Unexpected TypeError: ${err.message}`);
          assert.ok(!(err instanceof RangeError), `Unexpected RangeError: ${err.message}`);
        }
      }
    },
    { runs: 300 },
  );
});

test('PBT [Session Merkle Parity]: randomized ParamRule[] and ExecutionRule leaves match ABI spec and Merkle proofs', () => {
  const CONDITIONS = Object.values(PARAM_CONDITION);

  function randomPerm(rng, index = rng.int(0, 0xffffffff)) {
    const ruleCount = rng.int(0, 6);
    const rules = [];
    for (let i = 0; i < ruleCount; i++) {
      rules.push({
        offset: rng.int(0, 8) * 32,
        condition: rng.pick(CONDITIONS),
        param: rng.hex(32),
      });
    }
    const executionRule = {
      validAfter: Number(rng.pick([0n, 1n, rng.bigint(0n, MAX_U48), MAX_U48])),
      interval: Number(rng.pick([0n, 60n, 3600n, rng.bigint(0n, MAX_U48), MAX_U48])),
      runs: Number(rng.pick([0n, 1n, 24n, rng.bigint(0n, MAX_U48), MAX_U48])),
    };
    return {
      index,
      target: rng.address(),
      sig: rng.selector(),
      valueLimit: rng.pick([0n, 1n, rng.bigint(0n, MAX_U256), MAX_U256]),
      rules,
      executionRule,
      operation: rng.pick([OPERATION.CALL, OPERATION.DELEGATE_CALL]),
    };
  }

  // 1. ABI layout, determinism, and single-field sensitivity (collision freedom).
  forAll(
    'session-merkle-abi-and-sensitivity',
    (rng) => randomPerm(rng),
    (perm) => {
      const enc1 = encodePermission(perm);
      const enc2 = encodePermission({
        ...perm,
        target: perm.target.toUpperCase().replace('0X', '0x'),
        sig: perm.sig.toUpperCase().replace('0X', '0x'),
      });
      assert.equal(enc1, enc2, 'encoding must be case-insensitive and deterministic');

      const bodyHex = enc1.slice(2);
      const expectedBytes = 352 + 96 * perm.rules.length;
      assert.equal(bodyHex.length, expectedBytes * 2, 'exact ABI byte length 352 + 96 * rules.length');
      // Outer tuple offset == 0x20, inner rules offset == 0x120.
      assert.equal(BigInt('0x' + bodyHex.slice(0, 64)), 0x20n);
      assert.equal(BigInt('0x' + bodyHex.slice(64 * 5, 64 * 6)), 0x120n);
      assert.equal(BigInt('0x' + bodyHex.slice(64 * 10, 64 * 11)), BigInt(perm.rules.length));

      const baseLeaf = permissionLeaf(perm);
      assert.match(baseLeaf, /^0x[0-9a-f]{64}$/);
      assert.equal(baseLeaf, keccak256(Buffer.from(bodyHex, 'hex')));

      // Flipping any field must change the leaf hash.
      assert.notEqual(
        permissionLeaf({ ...perm, index: (perm.index + 1) >>> 0 }),
        baseLeaf,
        'index mutation must change leaf',
      );
      assert.notEqual(
        permissionLeaf({ ...perm, operation: perm.operation === 0 ? 1 : 0 }),
        baseLeaf,
        'operation mutation must change leaf',
      );
      assert.notEqual(
        permissionLeaf({
          ...perm,
          valueLimit: perm.valueLimit === MAX_U256 ? 0n : perm.valueLimit + 1n,
        }),
        baseLeaf,
        'valueLimit mutation must change leaf',
      );
      assert.notEqual(
        permissionLeaf({
          ...perm,
          executionRule: {
            ...perm.executionRule,
            runs: perm.executionRule.runs === Number(MAX_U48) ? 0 : perm.executionRule.runs + 1,
          },
        }),
        baseLeaf,
        'executionRule.runs mutation must change leaf',
      );
      if (perm.rules.length > 0) {
        const mutatedRules = perm.rules.map((r, i) =>
          i === 0 ? { ...r, condition: (r.condition + 1) % 6 } : r,
        );
        assert.notEqual(
          permissionLeaf({ ...perm, rules: mutatedRules }),
          baseLeaf,
          'ParamRule condition mutation must change leaf',
        );
      }
    },
    { runs: 200 },
  );

  // 2. Sorted-pair Merkle tree proofs verify for every leaf across 1..12 permissions.
  forAll(
    'session-merkle-tree-proof-parity',
    (rng) => {
      const count = rng.int(1, 12);
      return Array.from({ length: count }, (_, i) => randomPerm(rng, i));
    },
    (perms) => {
      const leaves = perms.map(permissionLeaf);
      const uniqueLeaves = new Set(leaves);
      assert.equal(uniqueLeaves.size, leaves.length, 'distinct indexed permissions must have distinct leaves');

      const { root, proofs } = merkle(leaves);
      assert.equal(proofs.length, leaves.length);
      if (leaves.length === 1) {
        assert.equal(root, leaves[0]);
        assert.deepEqual(proofs[0], []);
      }
      for (let i = 0; i < leaves.length; i++) {
        assert.equal(
          verifySortedMerkleProof(leaves[i], proofs[i], root),
          true,
          `Merkle proof failed for leaf ${i}/${leaves.length}`,
        );
      }
    },
    { runs: 150 },
  );

  // 3. permissionMatchesCall soundness across all 6 ParamCondition operators.
  forAll(
    'session-permission-matches-call-soundness',
    (rng) => {
      const target = rng.address();
      const sig = rng.selector();
      const valueLimit = rng.bigint(0n, 10n ** 18n);
      const paramVal = rng.bigint(1n, MAX_U256 - 1n);
      const condition = rng.pick(CONDITIONS);
      const argVal = rng.pick([paramVal - 1n, paramVal, paramVal + 1n]);
      const callVal = rng.pick([0n, valueLimit, valueLimit + 1n]);
      return { target, sig, valueLimit, paramVal, condition, argVal, callVal };
    },
    ({ target, sig, valueLimit, paramVal, condition, argVal, callVal }) => {
      const perm = {
        index: 0,
        target,
        sig,
        valueLimit,
        rules: [{ offset: 0, condition, param: '0x' + word(paramVal) }],
        executionRule: { validAfter: 0, interval: 0, runs: 0 },
        operation: OPERATION.CALL,
      };
      const call = { to: target, value: callVal, data: sig + word(argVal) };
      const condOk =
        (condition === PARAM_CONDITION.EQUAL && argVal === paramVal) ||
        (condition === PARAM_CONDITION.GREATER_THAN && argVal > paramVal) ||
        (condition === PARAM_CONDITION.LESS_THAN && argVal < paramVal) ||
        (condition === PARAM_CONDITION.GREATER_THAN_OR_EQUAL && argVal >= paramVal) ||
        (condition === PARAM_CONDITION.LESS_THAN_OR_EQUAL && argVal <= paramVal) ||
        (condition === PARAM_CONDITION.NOT_EQUAL && argVal !== paramVal);
      const expected = callVal <= valueLimit && condOk;
      assert.equal(permissionMatchesCall(perm, call), expected);
    },
    { runs: 250 },
  );
});
