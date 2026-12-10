/**
 * Non-circular profileId derivation and deployment manifest verification (P03, W02).
 */

import { keccak256 } from '../onchain-ui/keccak.mjs';
import {
  DOMAIN_PROFILE_ID,
  ETHEREUM_L1_CHAIN_ID,
  GAS_BOUNDS,
  MAGIC_OP,
  SIZES,
  TIMING,
  ZERO_ADDRESS,
  ZERO_BYTES32,
} from './constants.mjs';
import { ProtocolError, normalizeAddress, normalizeBytes32 } from './codec.mjs';

const ENC = new TextEncoder();

/**
 * Pre-deployment profile template for First-Release Ethereum L1 native ETH PQ Vault.
 * Contains zero circular dependencies on deployed addresses or runtime code hashes.
 */
export const FIRST_RELEASE_PROFILE_SPEC = Object.freeze({
  specVersion: 1,
  protocolMagic: MAGIC_OP,
  chainId: Number(ETHEREUM_L1_CHAIN_ID),
  asset: 'ETH',
  scheme: 'FIPS-205-SLH-DSA-SHA2-128s-pure-empty-ctx',
  publicKeyBytes: SIZES.PK_LEN,
  signatureBytes: SIZES.SIG_LEN,
  maxLegs: SIZES.MAX_LEGS,
  maxOpBytes: SIZES.MAX_OP_LEN,
  ordinaryMaxWindowSec: TIMING.ORDINARY_MAX_WINDOW_SEC,
  mgmtMaxWindowSec: TIMING.MGMT_MAX_WINDOW_SEC,
  recoveryDelaySec: TIMING.RECOVERY_DELAY_SEC,
  recoveryFinalizeWindowSec: TIMING.RECOVERY_FINALIZE_WINDOW_SEC,
  recipientCallGas: Number(GAS_BOUNDS.RECIPIENT_CALL_GAS),
  vaultReimbursement: false,
  upgradeable: false,
});

function canonicalJson(obj) {
  if (obj === null || typeof obj !== 'object') {
    return JSON.stringify(obj);
  }
  if (Array.isArray(obj)) {
    return '[' + obj.map(canonicalJson).join(',') + ']';
  }
  const keys = Object.keys(obj).sort();
  return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonicalJson(obj[k])).join(',') + '}';
}

/**
 * Deterministic profileId = keccak256("BKVLT001:PROF" || canonicalJson(spec)).
 */
export function deriveProfileId(spec = FIRST_RELEASE_PROFILE_SPEC) {
  const payload = DOMAIN_PROFILE_ID + canonicalJson(spec);
  return keccak256(ENC.encode(payload));
}

export const FIRST_RELEASE_PROFILE_ID = deriveProfileId(FIRST_RELEASE_PROFILE_SPEC);

/**
 * Validate a signed deployment manifest structure against a pre-deployment profile spec.
 */
export function validateDeploymentManifest(manifest, expectedSpec = FIRST_RELEASE_PROFILE_SPEC) {
  if (!manifest || typeof manifest !== 'object') {
    throw new ProtocolError('INVALID_MANIFEST', 'Manifest must be an object');
  }
  const expectedProfileId = deriveProfileId(expectedSpec);
  const profileId = normalizeBytes32(manifest.profileId);
  if (profileId !== expectedProfileId) {
    throw new ProtocolError('PROFILE_MISMATCH', `Manifest profileId ${profileId} != derived ${expectedProfileId}`);
  }
  if (Number(manifest.chainId) !== expectedSpec.chainId) {
    throw new ProtocolError('CHAIN_MISMATCH', `Manifest chainId ${manifest.chainId} != ${expectedSpec.chainId}`);
  }
  const verifierAddress = normalizeAddress(manifest.verifierAddress);
  const factoryAddress = normalizeAddress(manifest.factoryAddress);
  if (verifierAddress === ZERO_ADDRESS || factoryAddress === ZERO_ADDRESS) {
    throw new ProtocolError('INVALID_ADDRESS', 'Manifest verifier and factory addresses must be non-zero');
  }
  const verifierCodeHash = normalizeBytes32(manifest.verifierCodeHash);
  const factoryCodeHash = normalizeBytes32(manifest.factoryCodeHash);
  const vaultRuntimeCodeHash = normalizeBytes32(manifest.vaultRuntimeCodeHash);
  const abiHash = normalizeBytes32(manifest.abiHash);
  for (const [k, v] of [
    ['verifierCodeHash', verifierCodeHash],
    ['factoryCodeHash', factoryCodeHash],
    ['vaultRuntimeCodeHash', vaultRuntimeCodeHash],
    ['abiHash', abiHash],
  ]) {
    if (v === ZERO_BYTES32) {
      throw new ProtocolError('INVALID_HASH', `Manifest ${k} must be non-zero`);
    }
  }
  if (typeof manifest.releaseVersion !== 'string' || !manifest.releaseVersion.trim()) {
    throw new ProtocolError('INVALID_MANIFEST', 'Manifest releaseVersion required');
  }
  if (typeof manifest.sourceCommit !== 'string' || !/^[0-9a-f]{40}$/i.test(manifest.sourceCommit)) {
    throw new ProtocolError('INVALID_MANIFEST', 'Manifest sourceCommit must be 40-char git SHA');
  }
  return {
    ...manifest,
    profileId,
    verifierAddress,
    factoryAddress,
    verifierCodeHash,
    factoryCodeHash,
    vaultRuntimeCodeHash,
    abiHash,
  };
}
