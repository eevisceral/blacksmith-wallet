/**
 * ERC-8004 Agent Identity & Reputation Registry metadata/attestation bridge
 * (`mcp/bridges/erc8004.mjs`).
 * - Builds and validates ERC-8004 agent registration JSON (`registration-v1`)
 * - Encodes Identity & Reputation Registry contract calls (`register`, `setAgentURI`, `giveFeedback`)
 * - Enforces fail-closed counterparty reputation policy gates
 * - Creates and verifies cryptographic agent identity + safety attestations
 * Zero npm dependencies.
 */
import { isAddress } from '../../onchain-ui/kernel.mjs';
import { VERSION_HOST } from '../../onchain-ui/host-pin.mjs';
import { keccak256 } from '../eth-crypto.mjs';
import { castSign, castVerify } from '../cast-sign.mjs';
import { canonicalJson } from '../policy.mjs';
import { sanitizeChainString } from '../taint.mjs';

function sanitizeChainText(raw, maxLen = 120) {
  return sanitizeChainString(raw, { maxLen });
}

export const ERC8004_REGISTRATION_TYPE = 'https://eips.ethereum.org/EIPS/eip-8004#registration-v1';
const ATTESTATION_DOMAIN = 'blacksmith-erc8004-attestation-v1\n';

function selectorOf(sig) {
  return keccak256(Buffer.from(sig)).slice(2, 10);
}

export const ERC8004_SELECTORS = Object.freeze({
  register: selectorOf('register(string)'),
  setAgentURI: selectorOf('setAgentURI(uint256,string)'),
  giveFeedback: selectorOf('giveFeedback(uint256,int128,uint8,string,string,string,string,bytes32)'),
  getSummary: selectorOf('getSummary(uint256,address[],string,string)'),
});

const SAFE_URI_RE = /^(https?:\/\/|ipfs:\/\/|ar:\/\/|web3:\/\/|data:application\/json;base64,)/i;
const UNSAFE_URI_RE = /^(javascript:|vbscript:|data:text\/html)/i;

function isSafeUri(uri) {
  const s = String(uri || '').trim();
  if (!s || UNSAFE_URI_RE.test(s)) return false;
  return SAFE_URI_RE.test(s);
}

function u256(n) {
  const v = BigInt(n);
  if (v < 0n || v >= 1n << 256n) throw new Error('erc8004: uint256 value out of range.');
  return v.toString(16).padStart(64, '0');
}

function i128Word(n) {
  const v = BigInt(n);
  const min = -(1n << 127n);
  const max = (1n << 127n) - 1n;
  if (v < min || v > max) throw new Error('erc8004: int128 value out of range.');
  const twos = v < 0n ? (1n << 256n) + v : v;
  return twos.toString(16).padStart(64, '0');
}

function encodeString(str) {
  const buf = Buffer.from(String(str || ''), 'utf8');
  const len = buf.length;
  const paddedLen = Math.ceil(len / 32) * 32;
  const padded = Buffer.alloc(paddedLen);
  buf.copy(padded);
  return u256(len) + padded.toString('hex');
}

/**
 * Build a canonical ERC-8004 Agent Identity registration metadata document.
 */
export function buildAgentRegistration({
  name,
  description = '',
  account,
  chainId = 1,
  identityRegistry = '',
  agentId = null,
  image = '',
  services = [],
  supportedTrust = ['reputation', 'crypto-economic'],
  policyHash = '',
  versionHost = VERSION_HOST,
  active = true,
} = {}) {
  const cleanName = sanitizeChainText(String(name || '').trim(), 120);
  if (!cleanName) throw new Error('erc8004: agent name is required.');
  const normAccount = String(account || '').trim().toLowerCase();
  if (!isAddress(normAccount)) throw new Error('erc8004: valid agent smart account address is required.');

  if (image && !isSafeUri(image)) {
    throw new Error(`erc8004: unsafe image URI "${image}".`);
  }

  const normServices = [];
  for (let i = 0; i < (services || []).length; i++) {
    const svc = services[i];
    if (!svc || typeof svc !== 'object') throw new Error(`erc8004: services[${i}] must be an object.`);
    const svcName = sanitizeChainText(String(svc.name || '').trim(), 64);
    const endpoint = String(svc.endpoint || '').trim();
    if (!svcName || !endpoint) throw new Error(`erc8004: services[${i}] requires name and endpoint.`);
    if (UNSAFE_URI_RE.test(endpoint)) throw new Error(`erc8004: services[${i}] has unsafe endpoint URI.`);
    normServices.push({
      name: svcName,
      endpoint,
      ...(svc.version ? { version: sanitizeChainText(String(svc.version), 32) } : {}),
    });
  }

  const registrations = [];
  if (identityRegistry && isAddress(identityRegistry) && agentId != null) {
    registrations.push({
      agentId: Number(agentId),
      agentRegistry: `eip155:${Number(chainId)}:${identityRegistry.toLowerCase()}`,
    });
  }

  return {
    type: ERC8004_REGISTRATION_TYPE,
    name: cleanName,
    description: sanitizeChainText(String(description || '').trim(), 500),
    ...(image ? { image } : {}),
    services: normServices,
    active: Boolean(active),
    registrations,
    supportedTrust: Array.isArray(supportedTrust) ? supportedTrust.map((t) => sanitizeChainText(String(t), 64)) : [],
    blacksmith: {
      account: normAccount,
      chainId: Number(chainId),
      versionHost: String(versionHost || VERSION_HOST).toLowerCase(),
      ...(policyHash ? { policyHash: String(policyHash).toLowerCase() } : {}),
    },
  };
}

/**
 * Validate an untrusted ERC-8004 registration JSON document (fail-closed on unsafe URIs or missing fields).
 */
export function validateAgentRegistration(doc) {
  const errors = [];
  if (!doc || typeof doc !== 'object' || Array.isArray(doc)) {
    return { ok: false, errors: ['registration must be a JSON object.'], sanitized: null };
  }
  if (doc.type !== ERC8004_REGISTRATION_TYPE) {
    errors.push(`unexpected registration type "${doc.type}" (expected "${ERC8004_REGISTRATION_TYPE}").`);
  }
  const name = sanitizeChainText(String(doc.name || '').trim(), 120);
  if (!name) errors.push('missing or empty name.');
  if (doc.image && !isSafeUri(doc.image)) {
    errors.push(`unsafe image URI "${doc.image}".`);
  }
  if (doc.services != null) {
    if (!Array.isArray(doc.services)) {
      errors.push('services must be an array.');
    } else {
      for (let i = 0; i < doc.services.length; i++) {
        const s = doc.services[i];
        if (!s || typeof s !== 'object' || !s.name || !s.endpoint) {
          errors.push(`services[${i}] must have name and endpoint.`);
        } else if (UNSAFE_URI_RE.test(String(s.endpoint))) {
          errors.push(`services[${i}] has unsafe URI scheme.`);
        }
      }
    }
  }
  if (doc.blacksmith && doc.blacksmith.account && !isAddress(doc.blacksmith.account)) {
    errors.push(`invalid blacksmith.account "${doc.blacksmith.account}".`);
  }
  return {
    ok: errors.length === 0,
    errors,
    sanitized: errors.length === 0 ? { ...doc, name, description: sanitizeChainText(String(doc.description || ''), 500) } : null,
  };
}

/**
 * ABI-encode `register(string agentURI)` for the ERC-8004 Identity Registry.
 */
export function encodeRegisterAgentCall({ agentURI } = {}) {
  const uri = String(agentURI || '').trim();
  if (!isSafeUri(uri)) throw new Error(`erc8004: invalid or unsafe agentURI "${agentURI}".`);
  return '0x' + ERC8004_SELECTORS.register + u256(32) + encodeString(uri);
}

/**
 * ABI-encode `setAgentURI(uint256 agentId, string agentURI)` for the ERC-8004 Identity Registry.
 */
export function encodeSetAgentURICall({ agentId, agentURI } = {}) {
  const uri = String(agentURI || '').trim();
  if (!isSafeUri(uri)) throw new Error(`erc8004: invalid or unsafe agentURI "${agentURI}".`);
  return '0x' + ERC8004_SELECTORS.setAgentURI + u256(agentId) + u256(64) + encodeString(uri);
}

/**
 * ABI-encode `giveFeedback(uint256 agentId, int128 value, uint8 valueDecimals, string tag1, string tag2, string endpoint, string feedbackURI, bytes32 feedbackHash)`.
 */
export function encodeGiveFeedbackCall({
  agentId,
  value,
  valueDecimals = 0,
  tag1 = '',
  tag2 = '',
  endpoint = '',
  feedbackURI = '',
  feedbackHash = '0x' + '00'.repeat(32),
} = {}) {
  const dec = Number(valueDecimals);
  if (!Number.isInteger(dec) || dec < 0 || dec > 18) {
    throw new Error('erc8004: valueDecimals must be an integer in [0, 18].');
  }
  if (feedbackURI && !isSafeUri(feedbackURI)) {
    throw new Error(`erc8004: unsafe feedbackURI "${feedbackURI}".`);
  }
  const fh = String(feedbackHash || '').replace(/^0x/i, '').toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(fh)) {
    throw new Error('erc8004: feedbackHash must be a 32-byte 0x-hex string.');
  }
  const s1 = encodeString(sanitizeChainText(tag1, 64));
  const s2 = encodeString(sanitizeChainText(tag2, 64));
  const s3 = encodeString(endpoint);
  const s4 = encodeString(feedbackURI);
  const off1 = 8 * 32;
  const off2 = off1 + s1.length / 2;
  const off3 = off2 + s2.length / 2;
  const off4 = off3 + s3.length / 2;
  return (
    '0x' +
    ERC8004_SELECTORS.giveFeedback +
    u256(agentId) +
    i128Word(value) +
    u256(dec) +
    u256(off1) +
    u256(off2) +
    u256(off3) +
    u256(off4) +
    fh +
    s1 +
    s2 +
    s3 +
    s4
  );
}

/**
 * Evaluate counterparty ERC-8004 reputation against policy floors (fail-closed).
 */
export function evaluateReputationGate({
  agentId,
  score,
  feedbackCount = 0,
  minScore = 0,
  minFeedbackCount = 0,
  allowAgentIds = null,
  denyAgentIds = null,
} = {}) {
  const idStr = String(agentId ?? '').trim();
  if (!idStr) return { allowed: false, reason: 'erc8004: missing counterparty agentId.' };

  if (Array.isArray(denyAgentIds) && denyAgentIds.map(String).includes(idStr)) {
    return { allowed: false, reason: `erc8004: agentId ${idStr} is explicitly denied.` };
  }
  if (Array.isArray(allowAgentIds) && allowAgentIds.length > 0 && !allowAgentIds.map(String).includes(idStr)) {
    return { allowed: false, reason: `erc8004: agentId ${idStr} is not in allowAgentIds.` };
  }
  const cnt = Number(feedbackCount);
  if (!Number.isFinite(cnt) || cnt < Number(minFeedbackCount || 0)) {
    return {
      allowed: false,
      reason: `erc8004: agentId ${idStr} feedbackCount ${cnt} is below required minimum ${minFeedbackCount}.`,
    };
  }
  const sc = Number(score);
  if (!Number.isFinite(sc) || sc < Number(minScore || 0)) {
    return {
      allowed: false,
      reason: `erc8004: agentId ${idStr} reputation score ${sc} is below required floor ${minScore}.`,
    };
  }
  return { allowed: true, reason: '' };
}

export function attestationDigest(payload) {
  return keccak256(Buffer.from(ATTESTATION_DOMAIN + canonicalJson(payload), 'utf8'));
}

/**
 * Create a cryptographically signed ERC-8004 Agent Identity + Blacksmith guardrail attestation.
 */
export function createAgentAttestation({
  registration,
  reputation = null,
  policyHash = '',
  auditHeadHash = '',
  signer,
  keystoreFile = '',
  passwordFile = '',
  signFn = null,
  now = Date.now(),
} = {}) {
  const validation = validateAgentRegistration(registration);
  if (!validation.ok) {
    throw new Error(`erc8004: invalid registration (${validation.errors.join('; ')}).`);
  }
  const signerAddr = String(signer || '').trim().toLowerCase();
  if (!isAddress(signerAddr)) throw new Error('erc8004: valid signer address is required.');

  const payload = {
    version: 1,
    issuedAt: Number(now),
    signer: signerAddr,
    registration: validation.sanitized,
    reputation: reputation || null,
    policyHash: String(policyHash || '').toLowerCase(),
    auditHeadHash: String(auditHeadHash || '').toLowerCase(),
  };
  const digest = attestationDigest(payload);
  const signature =
    typeof signFn === 'function'
      ? signFn(digest)
      : castSign(keystoreFile, passwordFile, digest, { personal: true });
  if (!/^0x[0-9a-fA-F]{130}$/.test(String(signature || ''))) {
    throw new Error('erc8004: signer did not return a valid 65-byte ECDSA signature.');
  }
  return { ...payload, digest, signature };
}

/**
 * Verify an ERC-8004 agent attestation bundle offline.
 */
export function verifyAgentAttestation(attestation, { expectedSigner = '', verifyFn = null } = {}) {
  if (!attestation || typeof attestation !== 'object') {
    return { ok: false, error: 'erc8004: attestation must be an object.' };
  }
  const { digest, signature, ...payload } = attestation;
  const computed = attestationDigest(payload);
  if (String(digest || '').toLowerCase() !== computed.toLowerCase()) {
    return { ok: false, error: 'erc8004: attestation digest mismatch (payload tampered).' };
  }
  const signer = String(expectedSigner || payload.signer || '').trim().toLowerCase();
  if (!isAddress(signer)) {
    return { ok: false, error: 'erc8004: invalid signer address.' };
  }
  if (expectedSigner && payload.signer && signer !== String(payload.signer).toLowerCase()) {
    return { ok: false, error: `erc8004: signer ${payload.signer} does not match expected ${signer}.` };
  }
  const valid =
    typeof verifyFn === 'function'
      ? Boolean(verifyFn(signer, computed, signature))
      : castVerify(signer, computed, signature, { personal: true });
  if (!valid) {
    return { ok: false, error: 'erc8004: attestation ECDSA signature verification failed.' };
  }
  return { ok: true, signer, digest: computed, error: '' };
}
