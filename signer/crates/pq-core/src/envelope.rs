//! Transport schemas (`UnsignedIntent`, `SignedEnvelope`, `AccountDescriptor`, `WalletError`)
//! and canonical-bytes-only `HumanSummary` matching `pq-protocol/journal.mjs`.

use serde::{Deserialize, Serialize};

use crate::codec::{
    add_u256_be, bytes_to_hex, checksum_address, compute_key_fingerprint, compute_operation_id,
    decode_operation, format_u256_be, format_wei_as_eth, hex_to_bytes, hex_to_fixed, Operation,
    OperationBody, ProtocolError,
};
use crate::constants::{
    ACCOUNT_DESCRIPTOR_MAX_BYTES, PROTOCOL_VERSION, SIGNED_ENVELOPE_MAX_BYTES, SIG_LEN,
    UNSIGNED_INTENT_MAX_BYTES,
};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct UnsignedIntent {
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_id: Option<String>,
    pub op_hex: String,
    #[serde(default)]
    pub created_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SignedEnvelope {
    pub version: String,
    pub operation_id: String,
    pub op_hex: String,
    pub signatures: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AccountDescriptor {
    pub version: String,
    pub chain_id: u64,
    pub vault: String,
    pub factory: String,
    pub verifier: String,
    pub profile_id: String,
    pub manifest_digest: String,
    pub expected_code_hash: String,
    pub salt: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deployment_tx_hash: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCategory {
    Retriable,
    NeedsReview,
    Blocked,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct WalletError {
    pub code: String,
    pub category: ErrorCategory,
    pub message: String,
    pub funds_changed: bool,
    pub authority_changed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct HumanLegSummary {
    pub index: usize,
    pub recipient_checksum: String,
    pub amount_wei: String,
    pub amount_eth: String,
}

/// Independent human-readable summary computed strictly from raw canonical BKVLT001 bytes.
/// Never trusts browser-provided labels, notes, or fiat conversions.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct HumanSummary {
    pub protocol: String,
    pub operation_id: String,
    pub op_kind: String,
    pub chain_id: u64,
    pub vault_checksum: String,
    pub profile_id: String,
    pub key_epoch: u64,
    pub sequence: u64,
    pub valid_from: u64,
    pub valid_until: u64,
    pub validity_window_sec: u64,
    pub required_signatures: usize,
    pub required_authority: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub legs: Vec<HumanLegSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_eth: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change_mask: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_daily_pk_fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_recovery_pk_fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_id: Option<String>,
    pub summary_line: String,
}

impl UnsignedIntent {
    pub fn validate(&self) -> Result<(Vec<u8>, Operation, [u8; 32]), ProtocolError> {
        let serialized = serde_json::to_vec(self)
            .map_err(|e| ProtocolError::new("INVALID_SCHEMA", e.to_string()))?;
        if serialized.len() > UNSIGNED_INTENT_MAX_BYTES {
            return Err(ProtocolError::new(
                "PAYLOAD_TOO_LARGE",
                "UnsignedIntent exceeds transport size cap",
            ));
        }
        if self.version != PROTOCOL_VERSION {
            return Err(ProtocolError::new(
                "UNSUPPORTED_VERSION",
                format!("Expected version {PROTOCOL_VERSION}"),
            ));
        }
        let op_bytes = hex_to_bytes(&self.op_hex, None)?;
        let decoded = decode_operation(&op_bytes)?;
        let op_id = compute_operation_id(&op_bytes)?;
        if let Some(ref provided) = self.operation_id {
            let norm = hex_to_fixed::<32>(provided)?;
            if norm != op_id {
                return Err(ProtocolError::new(
                    "OP_ID_MISMATCH",
                    "operationId does not match canonical opHex",
                ));
            }
        }
        Ok((op_bytes, decoded, op_id))
    }
}

pub type ValidatedEnvelope = (Vec<u8>, Operation, [u8; 32], Vec<Vec<u8>>);

impl SignedEnvelope {
    pub fn validate(&self) -> Result<ValidatedEnvelope, ProtocolError> {
        let serialized = serde_json::to_vec(self)
            .map_err(|e| ProtocolError::new("INVALID_SCHEMA", e.to_string()))?;
        if serialized.len() > SIGNED_ENVELOPE_MAX_BYTES {
            return Err(ProtocolError::new(
                "PAYLOAD_TOO_LARGE",
                "SignedEnvelope exceeds transport size cap",
            ));
        }
        if self.version != PROTOCOL_VERSION {
            return Err(ProtocolError::new(
                "UNSUPPORTED_VERSION",
                format!("Expected version {PROTOCOL_VERSION}"),
            ));
        }
        let op_bytes = hex_to_bytes(&self.op_hex, None)?;
        let decoded = decode_operation(&op_bytes)?;
        let op_id = compute_operation_id(&op_bytes)?;
        let provided_id = hex_to_fixed::<32>(&self.operation_id)?;
        if provided_id != op_id {
            return Err(ProtocolError::new(
                "OP_ID_MISMATCH",
                "operationId does not match canonical opHex",
            ));
        }
        let expected = decoded.expected_signature_count();
        if self.signatures.len() != expected {
            return Err(ProtocolError::new(
                "INVALID_SIG_COUNT",
                format!(
                    "Operation requires exactly {expected} signature(s), got {}",
                    self.signatures.len()
                ),
            ));
        }
        let mut sigs = Vec::with_capacity(expected);
        for s in &self.signatures {
            let b = hex_to_bytes(s, Some(SIG_LEN))?;
            sigs.push(b);
        }
        Ok((op_bytes, decoded, op_id, sigs))
    }
}

impl AccountDescriptor {
    pub fn validate(&self) -> Result<(), ProtocolError> {
        let serialized = serde_json::to_vec(self)
            .map_err(|e| ProtocolError::new("INVALID_SCHEMA", e.to_string()))?;
        if serialized.len() > ACCOUNT_DESCRIPTOR_MAX_BYTES {
            return Err(ProtocolError::new(
                "PAYLOAD_TOO_LARGE",
                "AccountDescriptor exceeds transport size cap",
            ));
        }
        if self.version != PROTOCOL_VERSION {
            return Err(ProtocolError::new(
                "UNSUPPORTED_VERSION",
                format!("Expected version {PROTOCOL_VERSION}"),
            ));
        }
        hex_to_fixed::<20>(&self.vault)?;
        hex_to_fixed::<20>(&self.factory)?;
        hex_to_fixed::<20>(&self.verifier)?;
        hex_to_fixed::<32>(&self.profile_id)?;
        hex_to_fixed::<32>(&self.manifest_digest)?;
        hex_to_fixed::<32>(&self.expected_code_hash)?;
        hex_to_fixed::<32>(&self.salt)?;
        if let Some(ref tx) = self.deployment_tx_hash {
            hex_to_fixed::<32>(tx)?;
        }
        Ok(())
    }
}

/// Build an independent human-readable approval summary directly from canonical BKVLT001 bytes.
pub fn summarize_operation(op_bytes: &[u8]) -> Result<HumanSummary, ProtocolError> {
    let op = decode_operation(op_bytes)?;
    let op_id = compute_operation_id(op_bytes)?;
    let vault_checksum = checksum_address(&op.vault);
    let op_kind = op.op_kind().name().to_string();
    let required_signatures = op.expected_signature_count();

    let mut legs_out = Vec::new();
    let mut total_eth = None;
    let mut change_mask_out = None;
    let mut new_daily_fp = None;
    let mut new_recovery_fp = None;
    let mut pending_id_out = None;

    let (required_authority, summary_line) = match &op.body {
        OperationBody::Pay { legs } => {
            let mut total = [0u8; 32];
            for (idx, leg) in legs.iter().enumerate() {
                total = add_u256_be(&total, &leg.amount).ok_or_else(|| {
                    ProtocolError::new("UINT_OVERFLOW", "Total PAY amount overflows uint256")
                })?;
                legs_out.push(HumanLegSummary {
                    index: idx,
                    recipient_checksum: checksum_address(&leg.recipient),
                    amount_wei: format_u256_be(&leg.amount),
                    amount_eth: format_wei_as_eth(&leg.amount),
                });
            }
            let total_str = format_wei_as_eth(&total);
            total_eth = Some(total_str.clone());
            let line = if legs_out.len() == 1 {
                format!(
                    "PAY {} ETH from {} to {} (chain {}, epoch {}, seq {})",
                    total_str, vault_checksum, legs_out[0].recipient_checksum, op.chain_id, op.key_epoch, op.sequence
                )
            } else {
                format!(
                    "PAY {} ETH across {} recipients from {} (chain {}, epoch {}, seq {})",
                    total_str, legs_out.len(), vault_checksum, op.chain_id, op.key_epoch, op.sequence
                )
            };
            ("daily".to_string(), line)
        }
        OperationBody::Void => (
            "daily".to_string(),
            format!(
                "VOID ordinary seq {} on {} (chain {}, epoch {})",
                op.sequence, vault_checksum, op.chain_id, op.key_epoch
            ),
        ),
        OperationBody::Rotate {
            change_mask,
            new_daily_pk,
            new_recovery_pk,
        } => {
            change_mask_out = Some(*change_mask as u8);
            new_daily_fp = Some(bytes_to_hex(&compute_key_fingerprint(new_daily_pk)));
            new_recovery_fp = Some(bytes_to_hex(&compute_key_fingerprint(new_recovery_pk)));
            (
                "daily + recovery + new-key possession".to_string(),
                format!(
                    "ROTATE (mask {}) on {} (chain {}, epoch {}, controlSeq {})",
                    *change_mask as u8, vault_checksum, op.chain_id, op.key_epoch, op.sequence
                ),
            )
        }
        OperationBody::StartRecovery {
            new_daily_pk,
            new_recovery_pk,
        } => {
            new_daily_fp = Some(bytes_to_hex(&compute_key_fingerprint(new_daily_pk)));
            new_recovery_fp = Some(bytes_to_hex(&compute_key_fingerprint(new_recovery_pk)));
            (
                "recovery + new daily/recovery possession".to_string(),
                format!(
                    "START_RECOVERY on {} (chain {}, epoch {}, recoverySeq {}) — freezes spending for 48h",
                    vault_checksum, op.chain_id, op.key_epoch, op.sequence
                ),
            )
        }
        OperationBody::CancelRecovery { pending_id } => {
            let pid = bytes_to_hex(pending_id);
            pending_id_out = Some(pid.clone());
            (
                "recovery".to_string(),
                format!(
                    "CANCEL_RECOVERY {} on {} (chain {}, frozenEpoch {}, startSeq {})",
                    pid, vault_checksum, op.chain_id, op.key_epoch, op.sequence
                ),
            )
        }
    };

    Ok(HumanSummary {
        protocol: PROTOCOL_VERSION.to_string(),
        operation_id: bytes_to_hex(&op_id),
        op_kind,
        chain_id: op.chain_id,
        vault_checksum,
        profile_id: bytes_to_hex(&op.profile_id),
        key_epoch: op.key_epoch,
        sequence: op.sequence,
        valid_from: op.valid_from,
        valid_until: op.valid_until,
        validity_window_sec: op.valid_until - op.valid_from,
        required_signatures,
        required_authority,
        legs: legs_out,
        total_eth,
        change_mask: change_mask_out,
        new_daily_pk_fingerprint: new_daily_fp,
        new_recovery_pk_fingerprint: new_recovery_fp,
        pending_id: pending_id_out,
        summary_line,
    })
}
