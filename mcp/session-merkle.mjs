/**
 * SessionKeyValidator permission leaf and Policy v2 -> Merkle compiler.
 * Encoding locked by onchain-ui/contracts/test/SessionLeaf.t.sol.
 * One leaf uses an empty merkle proof (root == leaf). Several leaves use a sorted pair tree.
 */
import { isAddress } from '../onchain-ui/kernel.mjs';
import { keccak256 } from './eth-crypto.mjs';

export const PARAM_CONDITION = Object.freeze({
  EQUAL: 0,
  GREATER_THAN: 1,
  LESS_THAN: 2,
  GREATER_THAN_OR_EQUAL: 3,
  LESS_THAN_OR_EQUAL: 4,
  NOT_EQUAL: 5,
});

export const OP_TO_PARAM_CONDITION = Object.freeze({
  eq: PARAM_CONDITION.EQUAL,
  gt: PARAM_CONDITION.GREATER_THAN,
  lt: PARAM_CONDITION.LESS_THAN,
  gte: PARAM_CONDITION.GREATER_THAN_OR_EQUAL,
  lte: PARAM_CONDITION.LESS_THAN_OR_EQUAL,
  neq: PARAM_CONDITION.NOT_EQUAL,
});

export const OPERATION = Object.freeze({
  CALL: 0,
  DELEGATE_CALL: 1,
});

const MAX_U48 = (1n << 48n) - 1n;
const MAX_U256 = (1n << 256n) - 1n;
const MAX_COMPILED_LEAVES_PER_RULE = 64;

function word(n) {
  const b = BigInt(n);
  if (b < 0n || b > MAX_U256) throw new Error(`ABI word out of uint256 range: ${n}`);
  return b.toString(16).padStart(64, '0');
}

function addrWord(a) {
  const s = String(a || '').replace(/^0x/i, '').toLowerCase();
  if (!/^[0-9a-f]{40}$/.test(s)) throw new Error(`Invalid address for Permission: ${a}`);
  return s.padStart(64, '0');
}

function selWord(sig) {
  const s = String(sig || '').replace(/^0x/i, '').toLowerCase();
  if (!/^[0-9a-f]{8}$/.test(s)) throw new Error(`Invalid 4-byte selector for Permission: ${sig}`);
  return s.padEnd(64, '0');
}

function bytes32Word(val) {
  if (typeof val === 'bigint' || typeof val === 'number') return word(val);
  const s = String(val ?? '').trim();
  if (/^0x[0-9a-fA-F]{1,64}$/.test(s)) {
    return s.slice(2).toLowerCase().padStart(64, '0');
  }
  if (/^\d+$/.test(s)) {
    return word(BigInt(s));
  }
  if (/^[0-9a-fA-F]{64}$/.test(s)) {
    return s.toLowerCase();
  }
  throw new Error(`Invalid bytes32 param value: ${val}`);
}

function normCondition(c) {
  if (typeof c === 'string') {
    const k = c.trim().toLowerCase();
    if (k in OP_TO_PARAM_CONDITION) return OP_TO_PARAM_CONDITION[k];
    const upper = c.trim().toUpperCase();
    if (upper in PARAM_CONDITION) return PARAM_CONDITION[upper];
  }
  const n = Number(c);
  if (!Number.isInteger(n) || n < 0 || n > 5) {
    throw new Error(`Invalid ParamCondition: ${c}`);
  }
  return n;
}

function normU48(v, label) {
  const b = BigInt(v || 0);
  if (b < 0n || b > MAX_U48) throw new Error(`${label} out of uint48 range: ${v}`);
  return b;
}

export function normalizeParamRule(rule) {
  if (!rule || typeof rule !== 'object') throw new Error('ParamRule must be an object.');
  const offset = BigInt(rule.offset ?? 0);
  if (offset < 0n || offset > MAX_U256) throw new Error(`Invalid ParamRule offset: ${rule.offset}`);
  const condition = normCondition(rule.condition ?? rule.op);
  const param = '0x' + bytes32Word(rule.param ?? rule.value);
  return { offset: Number(offset), condition, param };
}

export function normalizeExecutionRule(er) {
  if (!er || typeof er !== 'object') return { validAfter: 0, interval: 0, runs: 0 };
  return {
    validAfter: Number(normU48(er.validAfter ?? er.valid_after ?? 0, 'executionRule.validAfter')),
    interval: Number(normU48(er.interval ?? 0, 'executionRule.interval')),
    runs: Number(normU48(er.runs ?? 0, 'executionRule.runs')),
  };
}

export function encodePermission({
  index,
  target,
  sig,
  valueLimit,
  rules = [],
  executionRule = null,
  operation = 0,
}) {
  const er = normalizeExecutionRule(executionRule);
  const opNum = Number(operation || 0);
  if (opNum !== 0 && opNum !== 1) throw new Error(`Invalid Permission operation: ${operation}`);
  const normRules = Array.isArray(rules) ? rules.map(normalizeParamRule) : [];

  const head = [
    word(index),
    addrWord(target),
    selWord(sig),
    word(valueLimit),
    word(0x120),
    word(er.validAfter),
    word(er.interval),
    word(er.runs),
    word(opNum),
  ];
  const tail = [word(normRules.length)];
  for (const r of normRules) {
    tail.push(word(r.offset), word(r.condition), bytes32Word(r.param));
  }
  return '0x' + word(0x20) + head.join('') + tail.join('');
}

function keccakHex(hex) {
  const raw = keccak256(Buffer.from(hex.replace(/^0x/i, ''), 'hex'));
  const h = Buffer.isBuffer(raw) ? raw.toString('hex') : String(raw).replace(/^0x/i, '');
  return '0x' + h;
}

export function permissionLeaf(perm) {
  return keccakHex(encodePermission(perm));
}

function pair(a, b) {
  const left = BigInt(a) < BigInt(b) ? a : b;
  const right = BigInt(a) < BigInt(b) ? b : a;
  return keccakHex(left.replace(/^0x/i, '') + right.replace(/^0x/i, ''));
}

export function merkle(leaves) {
  if (!leaves.length) throw new Error('A limited session needs at least one permission.');
  if (leaves.length === 1) return { root: leaves[0], proofs: [[]] };
  let level = leaves.slice();
  const proof = leaves.map(() => []);
  let groups = leaves.map((_, i) => [i]);
  while (level.length > 1) {
    const next = [];
    const nextGroups = [];
    for (let i = 0; i < level.length; i += 2) {
      if (i + 1 === level.length) {
        next.push(level[i]);
        nextGroups.push(groups[i]);
        continue;
      }
      const parent = pair(level[i], level[i + 1]);
      for (const leafIdx of groups[i]) proof[leafIdx].push(level[i + 1]);
      for (const leafIdx of groups[i + 1]) proof[leafIdx].push(level[i]);
      next.push(parent);
      nextGroups.push([...groups[i], ...groups[i + 1]]);
    }
    level = next;
    groups = nextGroups;
  }
  return { root: level[0], proofs: proof };
}

export function sessionPermissions(session) {
  if (Array.isArray(session.permissions) && session.permissions.length > 0) {
    return session.permissions.map((p, i) => ({
      index: p.index != null ? Number(p.index) : i,
      target: String(p.target).toLowerCase(),
      sig: '0x' + String(p.sig).replace(/^0x/i, '').toLowerCase().slice(0, 8),
      valueLimit: p.valueLimit == null ? MAX_U256 : BigInt(p.valueLimit),
      rules: Array.isArray(p.rules) ? p.rules.map(normalizeParamRule) : [],
      executionRule: normalizeExecutionRule(p.executionRule),
      operation: Number(p.operation || 0),
    }));
  }
  const targets = session.targets || [];
  const selectors = session.selectors || [];
  if (!targets.length || !selectors.length) {
    throw new Error('A limited session needs one target and one selector.');
  }
  const valueLimit = session.valueLimit == null ? MAX_U256 : BigInt(session.valueLimit);
  const perms = [];
  let index = 0;
  for (const target of targets) {
    for (const sig of selectors) {
      perms.push({
        index,
        target,
        sig,
        valueLimit,
        rules: [],
        executionRule: { validAfter: 0, interval: 0, runs: 0 },
        operation: 0,
      });
      index += 1;
    }
  }
  return perms;
}

export function checkSessionSelectors(selectors) {
  for (const sig of selectors) {
    if (/^(?:0x)?(?:095ea7b3|39509351|a22cb465)$/i.test(sig)) {
      throw new Error('Standing allowance permissions are refused for sessions.');
    }
  }
}

export function sessionMerkle(session) {
  const perms = sessionPermissions(session);
  const leaves = perms.map(permissionLeaf);
  const tree = merkle(leaves);
  return { perms, ...tree };
}

/**
 * Evaluate whether a single on-chain Permission (target, sig, valueLimit, ParamRule[])
 * permits a concrete Kernel call. Mirrors SessionKeyValidator.sol comparison semantics.
 */
export function permissionMatchesCall(perm, call, { allowBareSelector = false } = {}) {
  if (String(perm.target).toLowerCase() !== String(call.to || '').toLowerCase()) return false;
  const raw = String(call.data || '0x').replace(/^0x/i, '').toLowerCase();
  if (raw.length < 8) return false;
  const sel = raw.slice(0, 8);
  const wantSel = String(perm.sig).replace(/^0x/i, '').toLowerCase();
  if (sel !== wantSel) return false;
  const val = BigInt(call.value || 0n);
  const lim = perm.valueLimit == null ? MAX_U256 : BigInt(perm.valueLimit);
  if (val > lim) return false;

  const rules = Array.isArray(perm.rules) ? perm.rules : [];
  if (!rules.length) return true;
  if (allowBareSelector && raw.length === 8) return true;

  const argsHex = raw.slice(8);
  for (const r of rules) {
    const nr = normalizeParamRule(r);
    const start = nr.offset * 2;
    if (start + 64 > argsHex.length) return false;
    const got = BigInt('0x' + argsHex.slice(start, start + 64));
    const want = BigInt(nr.param);
    if (nr.condition === PARAM_CONDITION.EQUAL && got !== want) return false;
    if (nr.condition === PARAM_CONDITION.GREATER_THAN && !(got > want)) return false;
    if (nr.condition === PARAM_CONDITION.LESS_THAN && !(got < want)) return false;
    if (nr.condition === PARAM_CONDITION.GREATER_THAN_OR_EQUAL && !(got >= want)) return false;
    if (nr.condition === PARAM_CONDITION.LESS_THAN_OR_EQUAL && !(got <= want)) return false;
    if (nr.condition === PARAM_CONDITION.NOT_EQUAL && got === want) return false;
  }
  return true;
}

function argToBytes32(val, type) {
  if (type === 'address') {
    if (!isAddress(String(val || ''))) throw new Error(`Invalid address argument value: ${val}`);
    return '0x' + addrWord(val);
  }
  return '0x' + bytes32Word(val);
}

/**
 * Compile compatible Policy Engine v2 rules into on-chain SessionKeyValidator
 * Permission[] leaves (with ParamRule[] and ExecutionRule), plus explicit warnings
 * for local-only policy rules that SessionKeyValidator cannot enforce on-chain.
 */
export function compilePolicyToSessionPerms(policy, opts = {}) {
  const permissions = [];
  const warnings = [];
  const coveredContractSels = new Set();

  // Default ExecutionRule derived from per_session rate limits if present.
  let defaultExecRule = { validAfter: 0, interval: 0, runs: 0 };
  const psRate = policy && policy.rate_limits && policy.rate_limits.per_session;
  if (psRate) {
    if (psRate.interval_seconds && psRate.max_ops) {
      defaultExecRule = normalizeExecutionRule({
        validAfter: opts.validAfter || 0,
        interval: psRate.interval_seconds,
        runs: psRate.max_ops,
      });
    } else if (psRate.max_ops_per_hour) {
      defaultExecRule = normalizeExecutionRule({
        validAfter: opts.validAfter || 0,
        interval: 3600,
        runs: psRate.max_ops_per_hour,
      });
    } else if (psRate.max_ops_per_day) {
      defaultExecRule = normalizeExecutionRule({
        validAfter: opts.validAfter || 0,
        interval: 86400,
        runs: psRate.max_ops_per_day,
      });
    }
  }

  // 1. Compile explicit contracts.<addr>.selectors.<4byte> argument trees.
  const contracts = (policy && policy.contracts) || {};
  for (const [contractAddr, spec] of Object.entries(contracts)) {
    const target = contractAddr.toLowerCase();
    const selectors = (spec && spec.selectors) || {};
    for (const [selKey, rule] of Object.entries(selectors)) {
      const sig = '0x' + String(selKey).replace(/^0x/i, '').toLowerCase();
      coveredContractSels.add(`${target}:${sig}`);
      const valueLimit = rule.max_value_wei != null ? BigInt(rule.max_value_wei) : 0n;
      const executionRule = rule.execution_rule
        ? normalizeExecutionRule(rule.execution_rule)
        : defaultExecRule;

      // Expand `in` argument constraints via Cartesian product into EQUAL ParamRules.
      let variants = [[]];
      let overflow = false;
      for (const arg of rule.args || []) {
        if (arg.op === 'in') {
          const vals = Array.isArray(arg.value) ? arg.value : [];
          if (!vals.length) {
            warnings.push(`contracts[${target}].selectors[${sig}]: empty 'in' list skipped.`);
            variants = [];
            break;
          }
          if (variants.length * vals.length > MAX_COMPILED_LEAVES_PER_RULE) {
            overflow = true;
            warnings.push(
              `contracts[${target}].selectors[${sig}]: 'in' expansion exceeds ${MAX_COMPILED_LEAVES_PER_RULE} leaves; argument at offset ${arg.offset} remains local-only.`,
            );
            continue;
          }
          const next = [];
          for (const base of variants) {
            for (const v of vals) {
              next.push([
                ...base,
                {
                  offset: Number(arg.offset),
                  condition: PARAM_CONDITION.EQUAL,
                  param: argToBytes32(v, arg.type),
                },
              ]);
            }
          }
          variants = next;
        } else if (arg.op in OP_TO_PARAM_CONDITION) {
          const pr = {
            offset: Number(arg.offset),
            condition: OP_TO_PARAM_CONDITION[arg.op],
            param: argToBytes32(arg.value, arg.type),
          };
          variants = variants.map((base) => [...base, pr]);
        } else {
          warnings.push(
            `contracts[${target}].selectors[${sig}]: unsupported on-chain op "${arg.op}" at offset ${arg.offset} remains local-only.`,
          );
        }
      }
      void overflow;

      for (const rules of variants) {
        permissions.push({
          index: permissions.length,
          target,
          sig,
          valueLimit,
          rules,
          executionRule,
          operation: OPERATION.CALL,
        });
      }
    }
  }

  // 2. Compile ERC-20 transfer(address,uint256) rules from max_erc20 + recipient allowlist / tiers.
  const maxErc = (policy && policy.max_erc20) || {};
  const tokenAddrs = new Set(Object.keys(maxErc).map((a) => a.toLowerCase()));
  const tierByRecipient = new Map();
  for (const tier of (policy && policy.recipient_tiers) || []) {
    for (const addr of tier.addresses || []) {
      tierByRecipient.set(addr.toLowerCase(), tier);
    }
  }
  const allRecipients = new Set([
    ...((policy && policy.allow_recipients) || []).map((a) => a.toLowerCase()),
    ...tierByRecipient.keys(),
  ]);
  const transferRecipients = [...allRecipients].filter((a) => !tokenAddrs.has(a));

  for (const [tokAddr, capVal] of Object.entries(maxErc)) {
    const target = tokAddr.toLowerCase();
    const sig = '0xa9059cbb';
    if (coveredContractSels.has(`${target}:${sig}`)) continue;
    const baseCap = BigInt(capVal);
    for (const recip of transferRecipients) {
      const tier = tierByRecipient.get(recip);
      let cap = baseCap;
      if (tier && tier.max_erc20_per_op && tier.max_erc20_per_op[target] != null) {
        const tierCap = BigInt(tier.max_erc20_per_op[target]);
        if (tierCap < cap) cap = tierCap;
      }
      permissions.push({
        index: permissions.length,
        target,
        sig,
        valueLimit: 0n,
        rules: [
          { offset: 0, condition: PARAM_CONDITION.EQUAL, param: '0x' + addrWord(recip) },
          { offset: 32, condition: PARAM_CONDITION.LESS_THAN_OR_EQUAL, param: '0x' + word(cap) },
        ],
        executionRule: defaultExecRule,
        operation: OPERATION.CALL,
      });
    }
  }

  // 3. Emit explicit warnings for local-only controls that cannot be expressed in SessionKeyValidator.
  if (policy && policy.windows && Object.keys(policy.windows).length > 0) {
    warnings.push('Rolling spend windows (policy.windows) are enforced locally by signerd/policy.mjs; SessionKeyValidator enforces per-call ParamRule caps only.');
  }
  if (policy && policy.portfolio_caps) {
    warnings.push('Portfolio-percentage caps (policy.portfolio_caps) are enforced locally by signerd/policy.mjs.');
  }
  if (policy && policy.rate_limits && (policy.rate_limits.max_ops_per_hour || policy.rate_limits.max_ops_per_day || policy.rate_limits.min_seconds_between_ops)) {
    warnings.push('Global/per-chain rate limits and cooldowns are enforced locally; only ExecutionRule(validAfter, interval, runs) is enforced on-chain.');
  }

  const targets = [...new Set(permissions.map((p) => p.target))];
  const selectors = [...new Set(permissions.map((p) => p.sig))];
  return { permissions, warnings, targets, selectors };
}

function permBody(perm) {
  return encodePermission(perm).slice(2 + 64);
}

export function encodeBatchProof(perms, proofs) {
  const bodies = perms.map(permBody);
  // Offsets are from the first offset word, not from the length word.
  const arrHead = perms.length * 32;
  let cursor = arrHead;
  const arrOffsets = bodies.map((b) => {
    const off = cursor;
    cursor += b.length / 2;
    return word(off);
  });
  const arr = word(perms.length) + arrOffsets.join('') + bodies.join('');
  const proofBodies = (proofs || []).map((proof) => {
    const words = (proof || []).map((p) => p.replace(/^0x/i, '').padStart(64, '0'));
    return word(words.length) + words.join('');
  });
  const proofHead = proofBodies.length * 32;
  let pc = proofHead;
  const proofOffsets = proofBodies.map((b) => {
    const off = pc;
    pc += b.length / 2;
    return word(off);
  });
  const proofArr = word(proofBodies.length) + proofOffsets.join('') + proofBodies.join('');
  const head = word(0x40) + word(0x40 + arr.length / 2);
  return '0x' + head + arr + proofArr;
}

export function encodePermissionProof(perm, proof) {
  // abi.encode(Permission) starts with a 0x20 offset word. The calldata pointer must land on the first field.
  const body = encodePermission(perm).replace(/^0x/i, '').slice(64);
  const proofWords = (proof || []).map((p) => p.replace(/^0x/i, '').padStart(64, '0'));
  const proofAt = 0x40 + body.length / 2;
  const head = word(0x40) + word(proofAt);
  const tail = word(proofWords.length) + proofWords.join('');
  return '0x' + head + body + tail;
}
