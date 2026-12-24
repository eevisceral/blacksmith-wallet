/**
 * Named transport & journal schemas for PQ Protected Accounts (W02).
 * Types: UnsignedIntent, SignedEnvelope, AccountDescriptor, ChainProfile,
 * ReceiptObservation, RecoveryRequest, WalletError, MigrationJournal.
 */

import { PROTOCOL_VERSION, SIZES, TRANSPORT_LIMITS } from './constants.mjs';
import {
  ProtocolError,
  computeOperationId,
  decodeOperation,
  expectedSignatureCount,
  hexToBytes,
  normalizeAddress,
  normalizeBytes32,
} from './codec.mjs';

export const NETWORK_STATES = Object.freeze(['Verified', 'Degraded', 'Disputed', 'Reconciling']);
export const ERROR_CATEGORIES = Object.freeze(['retriable', 'needs_review', 'blocked']);
export const LIFECYCLE_STATES = Object.freeze([
  'draft',
  'approved',
  'ready_to_submit',
  'submitted',
  'included',
  'settled',
  'replaced',
  'reverted',
  'unknown',
  'expired',
  'reorged',
]);

// Match the signer's UTF-8 wire limits, including multibyte JSON strings.
export function exceedsTransportLimit(text, maxBytes) {
  return text.length > maxBytes || new TextEncoder().encode(text).byteLength > maxBytes;
}

function assertString(v, label) {
  if (typeof v !== 'string' || !v.trim()) {
    throw new ProtocolError('INVALID_SCHEMA', `${label} must be a non-empty string`);
  }
}

export function validateUnsignedIntent(intent) {
  if (!intent || typeof intent !== 'object') {
    throw new ProtocolError('INVALID_SCHEMA', 'UnsignedIntent must be an object');
  }
  const serialized = JSON.stringify(intent);
  if (exceedsTransportLimit(serialized, TRANSPORT_LIMITS.UNSIGNED_INTENT_MAX_BYTES)) {
    throw new ProtocolError('PAYLOAD_TOO_LARGE', 'UnsignedIntent exceeds transport size cap');
  }
  if (intent.version !== PROTOCOL_VERSION) {
    throw new ProtocolError('UNSUPPORTED_VERSION', `Expected version ${PROTOCOL_VERSION}`);
  }
  const opBytes = hexToBytes(intent.opHex);
  const decoded = decodeOperation(opBytes);
  const opId = computeOperationId(opBytes);
  if (intent.operationId && normalizeBytes32(intent.operationId) !== opId) {
    throw new ProtocolError('OP_ID_MISMATCH', 'operationId does not match canonical opHex');
  }
  return {
    version: PROTOCOL_VERSION,
    operationId: opId,
    opHex: intent.opHex.toLowerCase(),
    decoded,
    createdAt: Number(intent.createdAt || 0),
  };
}

export function validateSignedEnvelope(envelope) {
  if (!envelope || typeof envelope !== 'object') {
    throw new ProtocolError('INVALID_SCHEMA', 'SignedEnvelope must be an object');
  }
  const serialized = JSON.stringify(envelope);
  if (exceedsTransportLimit(serialized, TRANSPORT_LIMITS.SIGNED_ENVELOPE_MAX_BYTES)) {
    throw new ProtocolError('PAYLOAD_TOO_LARGE', 'SignedEnvelope exceeds transport size cap');
  }
  if (envelope.version !== PROTOCOL_VERSION) {
    throw new ProtocolError('UNSUPPORTED_VERSION', `Expected version ${PROTOCOL_VERSION}`);
  }
  const opBytes = hexToBytes(envelope.opHex);
  const decoded = decodeOperation(opBytes);
  const opId = computeOperationId(opBytes);
  if (!envelope.operationId) throw new ProtocolError('INVALID_SCHEMA', 'SignedEnvelope requires operationId');
  if (normalizeBytes32(envelope.operationId) !== opId) {
    throw new ProtocolError('OP_ID_MISMATCH', 'operationId does not match canonical opHex');
  }
  if (!Array.isArray(envelope.signatures)) {
    throw new ProtocolError('INVALID_SCHEMA', 'SignedEnvelope requires signatures array');
  }
  const expected = expectedSignatureCount(decoded);
  if (envelope.signatures.length !== expected) {
    throw new ProtocolError(
      'INVALID_SIG_COUNT',
      `Operation requires exactly ${expected} signature(s), got ${envelope.signatures.length}`
    );
  }
  const signatures = envelope.signatures.map((s) => {
    hexToBytes(s, SIZES.SIG_LEN);
    return s.toLowerCase();
  });
  return {
    version: PROTOCOL_VERSION,
    operationId: opId,
    opHex: envelope.opHex.toLowerCase(),
    decoded,
    signatures,
  };
}

export function validateAccountDescriptor(desc) {
  if (!desc || typeof desc !== 'object') {
    throw new ProtocolError('INVALID_SCHEMA', 'AccountDescriptor must be an object');
  }
  const serialized = JSON.stringify(desc);
  if (exceedsTransportLimit(serialized, TRANSPORT_LIMITS.ACCOUNT_DESCRIPTOR_MAX_BYTES)) {
    throw new ProtocolError('PAYLOAD_TOO_LARGE', 'AccountDescriptor exceeds transport size cap');
  }
  if (desc.version !== PROTOCOL_VERSION) {
    throw new ProtocolError('UNSUPPORTED_VERSION', `Expected version ${PROTOCOL_VERSION}`);
  }
  return {
    version: PROTOCOL_VERSION,
    chainId: Number(desc.chainId),
    vault: normalizeAddress(desc.vault),
    factory: normalizeAddress(desc.factory),
    verifier: normalizeAddress(desc.verifier),
    profileId: normalizeBytes32(desc.profileId),
    manifestDigest: normalizeBytes32(desc.manifestDigest),
    expectedCodeHash: normalizeBytes32(desc.expectedCodeHash),
    salt: normalizeBytes32(desc.salt),
    deploymentTxHash: desc.deploymentTxHash ? normalizeBytes32(desc.deploymentTxHash) : null,
  };
}

export function createWalletError({ code, category, message, fundsChanged = false, authorityChanged = false }) {
  assertString(code, 'code');
  assertString(message, 'message');
  if (!ERROR_CATEGORIES.includes(category)) {
    throw new ProtocolError('INVALID_SCHEMA', `Unknown error category ${category}`);
  }
  return Object.freeze({
    code,
    category,
    message,
    fundsChanged: Boolean(fundsChanged),
    authorityChanged: Boolean(authorityChanged),
  });
}
