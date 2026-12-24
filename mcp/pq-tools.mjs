/**
 * Non-custodial Post-Quantum Protected Account MCP tools (W12–W14).
 * Strictly inspect, draft, explain, simulate, and opt-in policy-gated delivery
 * of already user-signed BKVLT001 envelopes. NEVER generates, stores, unlocks,
 * selects, or signs with PQ daily or recovery keys.
 */

import { CHAINS, parseAmt } from '../onchain-ui/kernel.mjs';
import { fmtAmt } from '../onchain-ui/util.mjs';
import { jrpc } from '../onchain-ui/rpc.mjs';
import { feesFromBlock } from '../onchain-ui/gas.mjs';
import {
  CHANGE_MASK,
  ETHEREUM_L1_CHAIN_ID,
  OP_KIND,
  OP_KIND_NAME,
  PROTOCOL_VERSION,
  TIMING,
  TRANSPORT_LIMITS,
} from '../pq-protocol/constants.mjs';
import {
  buildPossessionMessages,
  bytesToHex,
  computeOperationId,
  decodeOperation,
  encodeOperation,
  expectedSignatureCount,
  normalizeAddress,
  normalizeBytes32,
} from '../pq-protocol/codec.mjs';
import {
  computeEip7623Floor,
  encodeEnvelopeCall,
} from '../pq-protocol/abi.mjs';
import { FIRST_RELEASE_PROFILE_ID, FIRST_RELEASE_VAULT_CODE_HASH } from '../pq-protocol/manifest.mjs';
import { exceedsTransportLimit, validateSignedEnvelope, validateUnsignedIntent } from '../pq-protocol/journal.mjs';
import {
  EVIDENCE_STATE,
  checkGasBounds,
  inspectVaultAtPinnedBlock,
} from '../pq-protocol/evidence.mjs';
import { keystorePath, keystoreStatus, withPasswordFile } from './keystore.mjs';
import { castMktx } from './cast-sign.mjs';
import { loadPolicy, markDryRun, pqDeliveryPolicyCheck, sawDryRun } from './policy.mjs';

const SECRET_KEYS = [
  'passphrase',
  'password',
  'private_key',
  'privateKey',
  'pq_key',
  'pqKey',
  'pq_secret',
  'pqSecret',
  'daily_sk',
  'recovery_sk',
  'mnemonic',
  'seed',
  'secret',
  'keystore_pass',
  'sk',
];

function rejectPqSecrets(args) {
  if (!args || typeof args !== 'object') return;
  for (const k of SECRET_KEYS) {
    if (args[k] !== undefined && args[k] !== null && args[k] !== '') {
      throw new Error(
        'Refused: MCP is strictly non-custodial for PQ keys and never accepts secrets, seeds, or passphrases as tool arguments.'
      );
    }
  }
}

function parseJsonOrObj(v, label) {
  if (typeof v === 'string') {
    const cap = label === 'intent' ? TRANSPORT_LIMITS.UNSIGNED_INTENT_MAX_BYTES : TRANSPORT_LIMITS.SIGNED_ENVELOPE_MAX_BYTES;
    if (exceedsTransportLimit(v, cap)) throw new Error(`${label} exceeds transport size cap.`);
    try {
      return JSON.parse(v);
    } catch {
      throw new Error(`${label} is not valid JSON.`);
    }
  }
  if (v && typeof v === 'object' && !Array.isArray(v)) return v;
  throw new Error(`${label} must be an object or JSON string.`);
}

function parseOpKind(v) {
  if (typeof v === 'number' && v >= 1 && v <= 5) return v;
  const s = String(v || '').trim().toUpperCase();
  if (s === 'PAY' || s === '1') return OP_KIND.PAY;
  if (s === 'VOID' || s === '2') return OP_KIND.VOID;
  if (s === 'ROTATE' || s === '3') return OP_KIND.ROTATE;
  if (s === 'START_RECOVERY' || s === '4') return OP_KIND.START_RECOVERY;
  if (s === 'CANCEL_RECOVERY' || s === '5') return OP_KIND.CANCEL_RECOVERY;
  throw new Error('op_kind must be PAY, VOID, ROTATE, START_RECOVERY, or CANCEL_RECOVERY.');
}

function formatEth(wei) {
  return `${fmtAmt(BigInt(wei), 18)} ETH`;
}

function requiredAuthorityLabel(decoded) {
  switch (decoded.opKind) {
    case OP_KIND.PAY:
    case OP_KIND.VOID:
      return 'Current Daily PQ key (1 SLH-DSA-SHA2-128s signature)';
    case OP_KIND.ROTATE:
      return decoded.changeMask === CHANGE_MASK.BOTH
        ? 'Current Daily + Current Recovery + New Daily (BKVPK001 role 1) + New Recovery (BKVPK001 role 2) (4 signatures)'
        : 'Current Daily + Current Recovery + 1 changed-key possession proof (BKVPK001) (3 signatures)';
    case OP_KIND.START_RECOVERY:
      return 'Current Recovery + New Daily (BKVPK001 role 1) + New Recovery (BKVPK001 role 2) (3 signatures)';
    case OP_KIND.CANCEL_RECOVERY:
      return 'Current Recovery PQ key only (1 SLH-DSA-SHA2-128s signature; daily key has no veto)';
    default:
      return 'Unknown';
  }
}

function buildCorroborationCallers(s, explicitRpcs) {
  if (Array.isArray(explicitRpcs) && explicitRpcs.length > 0) {
    return explicitRpcs
      .map((u) => String(u || '').trim())
      .filter((u) => u && u !== s.url)
      .map((u) => (method, params) => jrpc(u, method, params));
  }
  if (s.custom) return [];
  const publicAlts = (CHAINS[1]?.rpcs || []).filter((u) => u && u !== s.url).slice(0, 2);
  return publicAlts.map((u) => (method, params) => jrpc(u, method, params));
}

export function createPqHandlers(withChain) {
  async function pqInspectVault(a) {
    rejectPqSecrets(a);
    const vault = normalizeAddress(a.vault);
    return withChain(1, a, async (s) => {
      const rpcCall = (method, params) => jrpc(s.url, method, params);
      const info = await inspectVaultAtPinnedBlock(rpcCall, vault, {
        expectedCodeHash:
          a.expected_code_hash !== undefined ? a.expected_code_hash : FIRST_RELEASE_VAULT_CODE_HASH,
        beaconUrl: a.beacon_url || null,
        corroborationRpcCalls: buildCorroborationCallers(s, a.corroboration_rpcs),
        allowCustomProfile: a.allow_custom_profile === true,
        exclusiveRpc: s.custom,
      });

      const lines = [
        `PQ Vault ${info.vault} on Ethereum L1 (chain 1):`,
        `- deployed: ${info.deployed ? 'yes' : 'no'}`,
        `- chain evidence: **${info.evidence.state}** (block ${info.evidence.blockNumber ?? 'n/a'}, finalized ${info.evidence.finalizedNumber ?? 'n/a'}, age ${info.evidence.ageSec ?? 'n/a'}s, exclusive RPC: ${s.custom ? 'yes' : 'no'})`,
      ];
      if (info.evidence.reasons.length) {
        lines.push(`- evidence notes: ${info.evidence.reasons.join(' ')}`);
      }
      if (info.deployed) {
        lines.push(`- balance: ${formatEth(info.balanceWei)} (${info.balanceWei} wei)`);
        lines.push(`- runtime codeHash: ${info.codeHash}`);
        lines.push(`- verifier: ${info.verifier}`);
        lines.push(`- profileId: ${info.profileId}`);
        lines.push(`- epoch: ${info.state.epoch}`);
        lines.push(
          `- sequences: ordinary=${info.state.ordinarySeq}, control=${info.state.controlSeq}, recovery=${info.state.recoverySeq}`
        );
        lines.push(`- dailyPk: ${info.state.dailyPk} (fp ${info.state.dailyPkFingerprint.slice(0, 14)}…)`);
        lines.push(`- recoveryPk: ${info.state.recoveryPk} (fp ${info.state.recoveryPkFingerprint.slice(0, 14)}…)`);
        if (info.state.recoveryActive && info.pending) {
          lines.push(
            `- RECOVERY ACTIVE (PAY/VOID/ROTATE frozen): pendingId=${info.pending.pendingId}, startSeq=${info.pending.startSeq}, eligibleAt=${info.pending.eligibleAt}, expiresAt=${info.pending.expiresAt}`
          );
        } else {
          lines.push('- pending recovery: none');
        }
        if (info.evidence.state === EVIDENCE_STATE.VERIFIED) {
          lines.push(
            '- claim: This vault independently verifies post-quantum authorization (FIPS 205 SLH-DSA-SHA2-128s) for spending and key changes on Ethereum L1 native ETH.'
          );
        } else {
          lines.push('- claim withheld: chain evidence is not Verified. Do not approve or submit new PQ operations.');
        }
      } else {
        lines.push(`- balance at address: ${formatEth(info.balanceWei)}`);
        lines.push('- Do not fund an undeployed vault address. Deploy via PQVaultFactory.createVault and verify finality first.');
      }
      return lines.join('\n');
    });
  }

  async function pqDraftIntent(a) {
    rejectPqSecrets(a);
    const opKind = parseOpKind(a.op_kind);
    const vault = normalizeAddress(a.vault);
    const profileId = a.profile_id ? normalizeBytes32(a.profile_id) : FIRST_RELEASE_PROFILE_ID;
    const now = Math.floor(Date.now() / 1000);
    const validFrom = a.valid_from != null ? BigInt(a.valid_from) : BigInt(Math.max(0, now - 30));
    const defaultSpan =
      opKind === OP_KIND.PAY || opKind === OP_KIND.VOID
        ? BigInt(TIMING.ORDINARY_DEFAULT_WINDOW_SEC)
        : BigInt(TIMING.MGMT_DEFAULT_WINDOW_SEC);
    const validUntil = a.valid_until != null ? BigInt(a.valid_until) : validFrom + defaultSpan;

    const op = {
      opKind,
      chainId: ETHEREUM_L1_CHAIN_ID,
      vault,
      profileId,
      keyEpoch: a.key_epoch,
      sequence: a.sequence,
      validFrom,
      validUntil,
    };

    if (opKind === OP_KIND.PAY) {
      if (!Array.isArray(a.legs) || !a.legs.length) {
        throw new Error('PAY requires 1..8 legs: [{ recipient, amount_eth | amount_wei }].');
      }
      op.legs = a.legs.map((leg, idx) => {
        if (!leg || typeof leg !== 'object') throw new Error(`legs[${idx}] must be an object.`);
        const amount =
          leg.amount_wei != null
            ? leg.amount_wei
            : leg.amount_eth != null
              ? parseAmt(String(leg.amount_eth), 18)
              : null;
        if (amount === null) throw new Error(`legs[${idx}] requires amount_eth or amount_wei.`);
        return { recipient: normalizeAddress(leg.recipient), amount };
      });
    } else if (opKind === OP_KIND.ROTATE) {
      op.changeMask = Number(a.change_mask);
      op.newDailyPk = normalizeBytes32(a.new_daily_pk);
      op.newRecoveryPk = normalizeBytes32(a.new_recovery_pk);
    } else if (opKind === OP_KIND.START_RECOVERY) {
      op.newDailyPk = normalizeBytes32(a.new_daily_pk);
      op.newRecoveryPk = normalizeBytes32(a.new_recovery_pk);
    } else if (opKind === OP_KIND.CANCEL_RECOVERY) {
      op.pendingId = normalizeBytes32(a.pending_id);
    }

    const opBytes = encodeOperation(op);
    const opHex = bytesToHex(opBytes);
    const operationId = computeOperationId(opBytes);
    const intent = {
      version: PROTOCOL_VERSION,
      operationId,
      opHex,
      createdAt: now,
    };
    const validated = validateUnsignedIntent(intent);

    const possessionMessages = buildPossessionMessages(op, opBytes).map((p) => ({
      role: p.role === 1 ? 'daily (1)' : 'recovery (2)',
      messageHex: p.messageHex,
    }));

    const out = {
      intent,
      requiredSignatures: expectedSignatureCount(validated.decoded),
      requiredAuthority: requiredAuthorityLabel(validated.decoded),
      possessionMessages,
      handoff:
        'Sign this UnsignedIntent in your independent local desktop signer or offline pq-cli. MCP never holds, unlocks, or signs with PQ keys.',
    };
    return JSON.stringify(out, null, 2);
  }

  async function pqExplainEnvelope(a) {
    rejectPqSecrets(a);
    let decoded;
    let opHex;
    let operationId;
    let signed = false;
    let sigCount = 0;
    let floorGas = null;
    let method = null;

    if (a.envelope != null) {
      const raw = parseJsonOrObj(a.envelope, 'envelope');
      const env = validateSignedEnvelope(raw);
      decoded = env.decoded;
      opHex = env.opHex;
      operationId = env.operationId;
      signed = true;
      sigCount = env.signatures.length;
      const encoded = encodeEnvelopeCall(env);
      method = encoded.method;
      floorGas = computeEip7623Floor(encoded.calldata);
    } else if (a.intent != null) {
      const raw = parseJsonOrObj(a.intent, 'intent');
      const intent = validateUnsignedIntent(raw);
      decoded = intent.decoded;
      opHex = intent.opHex;
      operationId = intent.operationId;
    } else if (typeof a.op_hex === 'string' && a.op_hex.trim()) {
      opHex = a.op_hex.trim().toLowerCase();
      decoded = decodeOperation(opHex);
      operationId = computeOperationId(opHex);
    } else {
      throw new Error('Pass envelope, intent, or op_hex.');
    }

    const lines = [
      `BKVLT001 ${OP_KIND_NAME[decoded.opKind]} (${signed ? `SignedEnvelope, ${sigCount} sig(s)` : 'Unsigned'})`,
      `- operationId: ${operationId}`,
      `- chainId: ${decoded.chainId} (${decoded.chainId === 1n ? 'Ethereum L1' : 'NON-L1'})`,
      `- vault: ${decoded.vault}`,
      `- profileId: ${decoded.profileId}${decoded.profileId === FIRST_RELEASE_PROFILE_ID ? ' (First-Release L1 ETH)' : ' (custom)'}`,
      `- keyEpoch: ${decoded.keyEpoch}, sequence: ${decoded.sequence}`,
      `- validity window: [${decoded.validFrom}, ${decoded.validUntil}) (${decoded.validUntil - decoded.validFrom}s)`,
      `- authority required: ${requiredAuthorityLabel(decoded)}`,
    ];

    if (decoded.opKind === OP_KIND.PAY) {
      let total = 0n;
      for (let i = 0; i < decoded.legs.length; i++) {
        const leg = decoded.legs[i];
        total += leg.amount;
        lines.push(`- leg[${i}]: ${formatEth(leg.amount)} (${leg.amount} wei) -> ${leg.recipient}`);
      }
      lines.push(`- total ETH: ${formatEth(total)} (${total} wei)`);
    } else if (decoded.opKind === OP_KIND.ROTATE) {
      lines.push(`- changeMask: ${decoded.changeMask}`);
      lines.push(`- newDailyPk: ${decoded.newDailyPk}`);
      lines.push(`- newRecoveryPk: ${decoded.newRecoveryPk}`);
    } else if (decoded.opKind === OP_KIND.START_RECOVERY) {
      lines.push(`- newDailyPk: ${decoded.newDailyPk}`);
      lines.push(`- newRecoveryPk: ${decoded.newRecoveryPk}`);
    } else if (decoded.opKind === OP_KIND.CANCEL_RECOVERY) {
      lines.push(`- pendingId: ${decoded.pendingId}`);
    }

    if (signed && method && floorGas !== null) {
      lines.push(`- vault method: PQVault.${method}`);
      lines.push(`- EIP-7623 calldata floor: ${floorGas} gas`);
    }
    return lines.join('\n');
  }

  async function simulateChecked(s, rawEnvelope, opts = {}) {
    const env = validateSignedEnvelope(parseJsonOrObj(rawEnvelope, 'envelope'));
    const rpcCall = (method, params) => jrpc(s.url, method, params);
    const info = await inspectVaultAtPinnedBlock(rpcCall, env.decoded.vault, {
      expectedCodeHash:
        opts.expectedCodeHash !== undefined ? opts.expectedCodeHash : FIRST_RELEASE_VAULT_CODE_HASH,
      beaconUrl: opts.beaconUrl || null,
      corroborationRpcCalls: buildCorroborationCallers(s, opts.corroborationRpcs),
      allowCustomProfile: opts.allowCustomProfile === true,
      exclusiveRpc: s.custom,
    });
    if (!info.deployed) {
      throw new Error(`PQ vault ${env.decoded.vault} is not deployed on Ethereum L1.`);
    }
    if (info.evidence.state !== EVIDENCE_STATE.VERIFIED) {
      throw new Error(
        `Refused: chain evidence is ${info.evidence.state} (${info.evidence.reasons.join(' ')}). New PQ submissions require Verified L1 evidence.`
      );
    }
    const { method, calldata } = encodeEnvelopeCall(env);
    const pinTag = { blockHash: info.evidence.blockHash, requireCanonical: true };
    const txObj = { to: env.decoded.vault, data: calldata };
    if (opts.from) txObj.from = normalizeAddress(opts.from);

    await rpcCall('eth_call', [txObj, pinTag]);
    const estHex = await rpcCall('eth_estimateGas', [txObj, pinTag]);
    const estGas = BigInt(estHex);
    const bounds = checkGasBounds(env.decoded.opKind, calldata, estGas);
    if (!bounds.withinBounds) {
      throw new Error(
        `Refused: estimated gas ${estGas} (floor ${bounds.floorGas}) exceeds ceiling ${bounds.effectiveCeiling}.`
      );
    }
    const latestBlock = await rpcCall('eth_getBlockByNumber', ['latest', false]);
    const fees = feesFromBlock(latestBlock || {});
    const requiredGas = estGas > bounds.floorGas ? estGas : bounds.floorGas;
    const gasLimit =
      requiredGas + 100_000n > bounds.effectiveCeiling ? bounds.effectiveCeiling : requiredGas + 100_000n;
    const maxOuterGasWei = gasLimit * fees.maxFeePerGas;

    return { env, info, method, calldata, estGas, gasLimit, bounds, fees, maxOuterGasWei };
  }

  async function pqSimulateEnvelope(a) {
    rejectPqSecrets(a);
    return withChain(1, a, async (s) => {
      const sim = await simulateChecked(s, a.envelope, {
        from: a.from || null,
        expectedCodeHash: a.expected_code_hash,
        beaconUrl: a.beacon_url || null,
        corroborationRpcs: a.corroboration_rpcs,
        allowCustomProfile: a.allow_custom_profile === true,
      });
      markDryRun(sim.env.operationId);
      return [
        `Simulation OK for ${OP_KIND_NAME[sim.env.decoded.opKind]} (${sim.env.operationId}):`,
        `- vault: ${sim.env.decoded.vault} (PQVault.${sim.method})`,
        `- chain evidence: ${sim.info.evidence.state} at block ${sim.info.evidence.blockNumber}`,
        `- estimated gas: ${sim.estGas} (EIP-7623 floor ${sim.bounds.floorGas}, ceiling ${sim.bounds.effectiveCeiling})`,
        `- suggested outer gasLimit: ${sim.gasLimit}`,
        `- outer maxFeePerGas: ${sim.fees.maxFeePerGas} wei, maxPriorityFeePerGas: ${sim.fees.maxPriorityFeePerGas} wei`,
        `- outer max gas cost: ${formatEth(sim.maxOuterGasWei)} (${sim.maxOuterGasWei} wei)`,
        `- dry-run recorded for operationId ${sim.env.operationId}.`,
      ].join('\n');
    });
  }

  async function pqDeliverEnvelope(a) {
    rejectPqSecrets(a);
    const live = a.live === true;
    return withChain(1, a, async (s) => {
      const sim = await simulateChecked(s, a.envelope, {
        expectedCodeHash: a.expected_code_hash,
        beaconUrl: a.beacon_url || null,
        corroborationRpcs: a.corroboration_rpcs,
        allowCustomProfile: a.allow_custom_profile === true,
      });

      if (!live) {
        markDryRun(sim.env.operationId);
        return [
          `Dry-run delivery OK (not broadcast; pass live: true to broadcast) for ${sim.env.operationId}:`,
          `- method: PQVault.${sim.method} on ${sim.env.decoded.vault}`,
          `- chain evidence: ${sim.info.evidence.state} at block ${sim.info.evidence.blockNumber}`,
          `- estimated gas: ${sim.estGas} (ceiling ${sim.bounds.effectiveCeiling})`,
          `- outer max gas cost: ${formatEth(sim.maxOuterGasWei)} (${sim.maxOuterGasWei} wei)`,
          `- outer tx target: ${sim.env.decoded.vault}`,
          `- calldata bytes: ${(sim.calldata.length - 2) / 2}`,
        ].join('\n');
      }

      if (!s.custom) {
        throw new Error(
          'Live PQ envelope delivery requires an exclusive RPC (rpc argument or Alchemy key), never the public snapshot.'
        );
      }

      const policy = loadPolicy();
      const denied = pqDeliveryPolicyCheck(sim.env, sim.maxOuterGasWei, policy);
      if (denied) throw new Error(denied);

      if (policy.pq_delivery.require_dry_run_first && !sawDryRun(sim.env.operationId)) {
        throw new Error(
          `Run pq_simulate_envelope or pq_deliver_envelope (dry-run) for ${sim.env.operationId} before live delivery.`
        );
      }

      const ks = keystoreStatus();
      if (!ks.present) {
        throw new Error('No outer-payer EOA keystore found. Import one with node mcp/keystore-cli.mjs or submit from your browser wallet / pq-cli.');
      }
      if (!ks.unlocked) {
        throw new Error('Outer-payer EOA keystore is locked. Call keystore({ action: "unlock" }) first.');
      }

      const payer = ks.address;
      const nonceHex = await jrpc(s.url, 'eth_getTransactionCount', [payer, 'pending']);
      const rawTx = withPasswordFile((pwFile) =>
        castMktx(keystorePath(), pwFile, {
          chainId: 1,
          nonce: BigInt(nonceHex),
          gasLimit: sim.gasLimit,
          maxFeePerGas: sim.fees.maxFeePerGas,
          maxPriorityFeePerGas: sim.fees.maxPriorityFeePerGas,
          to: sim.env.decoded.vault,
          data: sim.calldata,
        })
      );

      const txHash = await jrpc(s.url, 'eth_sendRawTransaction', [rawTx]);
      return [
        `Broadcast live PQ envelope ${sim.env.operationId}:`,
        `- txHash: ${txHash}`,
        `- outer payer (gas only): ${payer}`,
        `- vault: ${sim.env.decoded.vault} (PQVault.${sim.method})`,
        `- gasLimit: ${sim.gasLimit}, maxFeePerGas: ${sim.fees.maxFeePerGas} wei`,
      ].join('\n');
    });
  }

  return {
    pq_inspect_vault: pqInspectVault,
    pq_draft_intent: pqDraftIntent,
    pq_explain_envelope: pqExplainEnvelope,
    pq_simulate_envelope: pqSimulateEnvelope,
    pq_deliver_envelope: pqDeliverEnvelope,
  };
}

const RPC_SCHEMA = {
  type: 'string',
  description: 'Optional custom Ethereum L1 JSON-RPC URL (exclusive; never falls back to public).',
};

const ALCH_SCHEMA = {
  type: 'string',
  description: 'Optional Alchemy API key (exclusive L1 JSON-RPC when rpc is omitted).',
};

export const PQ_TOOLS = [
  {
    name: 'pq_inspect_vault',
    description:
      'Inspect an Ethereum L1 Post-Quantum Protected Account (PQVault) pinned to a single block: deployment, code hash, verifier, profileId, ETH balance, daily/recovery PQ key fingerprints, epoch, ordinary/control/recovery sequences, active recovery timers, and Verified/Degraded/Disputed/Reconciling chain evidence.',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['vault'],
      properties: {
        vault: { type: 'string', description: 'PQVault contract address (0x + 40 hex).' },
        rpc: RPC_SCHEMA,
        alchemy: ALCH_SCHEMA,
        beacon_url: { type: 'string' },
        corroboration_rpcs: { type: 'array', items: { type: 'string' } },
        expected_code_hash: { type: 'string', description: 'Optional pinned runtime code keccak256 (0x + 64 hex).' },
        allow_custom_profile: { type: 'boolean', description: 'Allow non-first-release profileId for testing.' },
      },
    },
  },
  {
    name: 'pq_draft_intent',
    description:
      'Draft a canonical BKVLT001 UnsignedIntent (PAY 1..8 legs, VOID, ROTATE, START_RECOVERY, or CANCEL_RECOVERY) plus any BKVPK001 possession messages for handoff to the user’s independent trusted local signer or offline pq-cli. Never holds, unlocks, or signs with PQ keys.',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['op_kind', 'vault', 'key_epoch', 'sequence'],
      properties: {
        op_kind: { type: 'string', enum: ['PAY', 'VOID', 'ROTATE', 'START_RECOVERY', 'CANCEL_RECOVERY'] },
        vault: { type: 'string', description: 'PQVault contract address.' },
        key_epoch: { type: ['integer', 'string'], description: 'Current vault key epoch (uint64).' },
        sequence: { type: ['integer', 'string'], description: 'Current ordinarySeq, controlSeq, recoverySeq, or startSeq.' },
        valid_from: { type: ['integer', 'string'], description: 'Unix seconds (inclusive); defaults to now.' },
        valid_until: { type: ['integer', 'string'], description: 'Unix seconds (exclusive); defaults to +15m ordinary / +24h mgmt.' },
        profile_id: { type: 'string', description: 'Optional 32-byte profileId; defaults to First-Release L1 ETH profile.' },
        legs: {
          type: 'array',
          description: 'For PAY: 1..8 legs of { recipient, amount_eth | amount_wei }.',
          items: {
            type: 'object',
            additionalProperties: false,
            required: ['recipient'],
            properties: {
              recipient: { type: 'string' },
              amount_eth: { type: 'string' },
              amount_wei: { type: ['string', 'integer'], minimum: 0, maximum: Number.MAX_SAFE_INTEGER },
            },
          },
        },
        change_mask: { type: 'integer', description: 'For ROTATE: 1=daily, 2=recovery, 3=both.' },
        new_daily_pk: { type: 'string', description: 'For ROTATE/START_RECOVERY: 32-byte SLH-DSA public key.' },
        new_recovery_pk: { type: 'string', description: 'For ROTATE/START_RECOVERY: 32-byte SLH-DSA public key.' },
        pending_id: { type: 'string', description: 'For CANCEL_RECOVERY: 32-byte pendingId.' },
      },
    },
  },
  {
    name: 'pq_explain_envelope',
    description:
      'Independently decode a raw BKVLT001 operation hex, UnsignedIntent, or SignedEnvelope into exact chain, vault, operation kind, legs/recipients/amounts, epoch/sequence, validity window, operationId, required PQ authority, and EIP-7623 calldata floor.',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        envelope: { description: 'SignedEnvelope object or JSON string.' },
        intent: { description: 'UnsignedIntent object or JSON string.' },
        op_hex: { type: 'string', description: 'Raw canonical BKVLT001 hex bytes.' },
      },
    },
  },
  {
    name: 'pq_simulate_envelope',
    description:
      'Simulate an already user-signed BKVLT001 SignedEnvelope via eth_call + eth_estimateGas against block-pinned Ethereum L1 state. Requires Verified chain evidence and enforces engineering + EIP-7825 gas ceilings.',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['envelope'],
      properties: {
        envelope: { description: 'SignedEnvelope object or JSON string.' },
        rpc: RPC_SCHEMA,
        alchemy: ALCH_SCHEMA,
        from: { type: 'string', description: 'Optional outer payer address for simulation.' },
        beacon_url: { type: 'string' },
        corroboration_rpcs: { type: 'array', items: { type: 'string' } },
        expected_code_hash: { type: 'string' },
        allow_custom_profile: { type: 'boolean' },
      },
    },
  },
  {
    name: 'pq_deliver_envelope',
    description:
      'Deliver an already user-signed BKVLT001 SignedEnvelope on Ethereum L1. Dry-run by default; live: true requires exclusive RPC, Verified chain evidence, prior dry-run, and opt-in pq_delivery policy in policy.json. Outer EOA pays gas only; MCP never holds or uses PQ keys.',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['envelope'],
      properties: {
        envelope: { description: 'SignedEnvelope object or JSON string.' },
        rpc: RPC_SCHEMA,
        alchemy: ALCH_SCHEMA,
        live: { type: 'boolean', description: 'Must be true to broadcast. Default false (dry-run).' },
        beacon_url: { type: 'string' },
        corroboration_rpcs: { type: 'array', items: { type: 'string' } },
        expected_code_hash: { type: 'string' },
        allow_custom_profile: { type: 'boolean' },
      },
    },
  },
];
