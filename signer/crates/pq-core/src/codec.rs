//! Canonical binary wire codec for BKVLT001 / BKVPK001 / BKVSE001 (W02).
//! Byte-for-byte compatible with `pq-protocol/codec.mjs` and `contracts-pq/src/PQVault.sol`.

use serde::{Deserialize, Serialize};
use tiny_keccak::{Hasher, Keccak};

use crate::constants::*;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtocolError {
    pub code: &'static str,
    pub message: String,
}

impl ProtocolError {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

impl std::fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for ProtocolError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum OpKind {
    Pay = 1,
    Void = 2,
    Rotate = 3,
    StartRecovery = 4,
    CancelRecovery = 5,
}

impl OpKind {
    pub fn from_u8(v: u8) -> Result<Self, ProtocolError> {
        match v {
            1 => Ok(Self::Pay),
            2 => Ok(Self::Void),
            3 => Ok(Self::Rotate),
            4 => Ok(Self::StartRecovery),
            5 => Ok(Self::CancelRecovery),
            _ => Err(ProtocolError::new(
                "INVALID_OP_KIND",
                format!("Unknown opKind {v}"),
            )),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Pay => "PAY",
            Self::Void => "VOID",
            Self::Rotate => "ROTATE",
            Self::StartRecovery => "START_RECOVERY",
            Self::CancelRecovery => "CANCEL_RECOVERY",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum KeyRole {
    Daily = 1,
    Recovery = 2,
}

impl KeyRole {
    pub fn from_u8(v: u8) -> Result<Self, ProtocolError> {
        match v {
            1 => Ok(Self::Daily),
            2 => Ok(Self::Recovery),
            _ => Err(ProtocolError::new(
                "INVALID_ROLE",
                format!("Invalid role {v}"),
            )),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Daily => "daily",
            Self::Recovery => "recovery",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum ChangeMask {
    Daily = 1,
    Recovery = 2,
    Both = 3,
}

impl ChangeMask {
    pub fn from_u8(v: u8) -> Result<Self, ProtocolError> {
        match v {
            1 => Ok(Self::Daily),
            2 => Ok(Self::Recovery),
            3 => Ok(Self::Both),
            _ => Err(ProtocolError::new(
                "INVALID_CHANGE_MASK",
                format!("Invalid ROTATE changeMask {v}"),
            )),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PayLeg {
    pub recipient: [u8; ADDRESS_LEN],
    pub amount: [u8; BYTES32_LEN], // 256-bit big-endian wei amount
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OperationBody {
    Pay {
        legs: Vec<PayLeg>,
    },
    Void,
    Rotate {
        change_mask: ChangeMask,
        new_daily_pk: [u8; PK_LEN],
        new_recovery_pk: [u8; PK_LEN],
    },
    StartRecovery {
        new_daily_pk: [u8; PK_LEN],
        new_recovery_pk: [u8; PK_LEN],
    },
    CancelRecovery {
        pending_id: [u8; BYTES32_LEN],
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Operation {
    pub chain_id: u64,
    pub vault: [u8; ADDRESS_LEN],
    pub profile_id: [u8; BYTES32_LEN],
    pub key_epoch: u64,
    pub sequence: u64,
    pub valid_from: u64,
    pub valid_until: u64,
    pub body: OperationBody,
}

impl Operation {
    pub fn op_kind(&self) -> OpKind {
        match self.body {
            OperationBody::Pay { .. } => OpKind::Pay,
            OperationBody::Void => OpKind::Void,
            OperationBody::Rotate { .. } => OpKind::Rotate,
            OperationBody::StartRecovery { .. } => OpKind::StartRecovery,
            OperationBody::CancelRecovery { .. } => OpKind::CancelRecovery,
        }
    }

    pub fn expected_signature_count(&self) -> usize {
        match &self.body {
            OperationBody::Pay { .. }
            | OperationBody::Void
            | OperationBody::CancelRecovery { .. } => 1,
            OperationBody::StartRecovery { .. } => 3,
            OperationBody::Rotate { change_mask, .. } => match change_mask {
                ChangeMask::Both => 4,
                ChangeMask::Daily | ChangeMask::Recovery => 3,
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PossessionMessage {
    pub role: KeyRole,
    pub op_bytes: Vec<u8>,
    pub operation: Operation,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetupChallenge {
    pub chain_id: u64,
    pub factory: [u8; ADDRESS_LEN],
    pub profile_id: [u8; BYTES32_LEN],
    pub vault: [u8; ADDRESS_LEN],
    pub daily_pk: [u8; PK_LEN],
    pub recovery_pk: [u8; PK_LEN],
    pub challenge: [u8; BYTES32_LEN],
    pub role: KeyRole,
}

pub fn keccak256(data: &[u8]) -> [u8; 32] {
    let mut k = Keccak::v256();
    k.update(data);
    let mut out = [0u8; 32];
    k.finalize(&mut out);
    out
}

pub fn bytes_to_hex(bytes: &[u8]) -> String {
    format!("0x{}", hex::encode(bytes))
}

pub fn hex_to_bytes(input: &str, expected_len: Option<usize>) -> Result<Vec<u8>, ProtocolError> {
    let body = input
        .strip_prefix("0x")
        .ok_or_else(|| ProtocolError::new("INVALID_HEX", "Expected 0x-prefixed hex string"))?;
    if body.len() % 2 != 0 {
        return Err(ProtocolError::new(
            "INVALID_HEX",
            "Hex string must have even length",
        ));
    }
    let bytes = hex::decode(body)
        .map_err(|_| ProtocolError::new("INVALID_HEX", "Invalid hex characters"))?;
    if let Some(exp) = expected_len {
        if bytes.len() != exp {
            return Err(ProtocolError::new(
                "INVALID_LENGTH",
                format!("Expected {exp} bytes, got {}", bytes.len()),
            ));
        }
    }
    Ok(bytes)
}

pub fn hex_to_fixed<const N: usize>(input: &str) -> Result<[u8; N], ProtocolError> {
    let bytes = hex_to_bytes(input, Some(N))?;
    let mut out = [0u8; N];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// Format a 20-byte Ethereum address using EIP-55 mixed-case checksum.
pub fn checksum_address(addr: &[u8; ADDRESS_LEN]) -> String {
    let lower = hex::encode(addr);
    let hash = hex::encode(keccak256(lower.as_bytes()));
    let mut out = String::with_capacity(42);
    out.push_str("0x");
    for (ch, hch) in lower.chars().zip(hash.chars()) {
        if ch.is_ascii_alphabetic() && hch >= '8' {
            out.push(ch.to_ascii_uppercase());
        } else {
            out.push(ch);
        }
    }
    out
}

/// Parse a canonical decimal or 0x-prefixed uint256 string into 32-byte big-endian bytes.
pub fn parse_u256_be(s: &str) -> Result<[u8; 32], ProtocolError> {
    if let Some(hex_body) = s.strip_prefix("0x") {
        if hex_body.is_empty() || hex_body.len() > 64 || !hex_body.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(ProtocolError::new("INVALID_UINT", "Invalid hex uint256"));
        }
        let padded = format!("{hex_body:0>64}");
        let bytes = hex::decode(padded).map_err(|_| ProtocolError::new("INVALID_UINT", "Invalid hex uint256"))?;
        let mut out = [0u8; 32];
        out.copy_from_slice(&bytes);
        return Ok(out);
    }
    if s.is_empty() || (s.len() > 1 && s.starts_with('0')) || !s.chars().all(|c| c.is_ascii_digit()) {
        return Err(ProtocolError::new(
            "INVALID_UINT",
            "Expected canonical decimal integer string",
        ));
    }
    let mut acc = [0u8; 32];
    for b in s.bytes() {
        let digit = (b - b'0') as u16;
        let mut carry = digit;
        for slot in acc.iter_mut().rev() {
            let v = (*slot as u16) * 10 + carry;
            *slot = (v & 0xff) as u8;
            carry = v >> 8;
        }
        if carry != 0 {
            return Err(ProtocolError::new("UINT_OVERFLOW", "uint256 overflow"));
        }
    }
    Ok(acc)
}

/// Format a 32-byte big-endian uint256 as a canonical base-10 string.
pub fn format_u256_be(bytes: &[u8; 32]) -> String {
    if bytes.iter().all(|&b| b == 0) {
        return "0".to_string();
    }
    let mut digits = vec![0u8];
    for &byte in bytes {
        let mut carry = byte as u16;
        for d in &mut digits {
            let v = (*d as u16) * 256 + carry;
            *d = (v % 10) as u8;
            carry = v / 10;
        }
        while carry > 0 {
            digits.push((carry % 10) as u8);
            carry /= 10;
        }
    }
    digits.into_iter().rev().map(|d| (b'0' + d) as char).collect()
}

/// Format wei (32-byte BE uint256) as exact ETH string (e.g. "1.0" or "0.15").
pub fn format_wei_as_eth(wei: &[u8; 32]) -> String {
    let dec = format_u256_be(wei);
    if dec.len() <= 18 {
        let frac = format!("{dec:0>18}");
        let trimmed = frac.trim_end_matches('0');
        if trimmed.is_empty() {
            "0".to_string()
        } else {
            format!("0.{trimmed}")
        }
    } else {
        let split = dec.len() - 18;
        let whole = &dec[..split];
        let frac = dec[split..].trim_end_matches('0');
        if frac.is_empty() {
            whole.to_string()
        } else {
            format!("{whole}.{frac}")
        }
    }
}

/// Add two 32-byte BE uint256 values, returning None on overflow.
pub fn add_u256_be(a: &[u8; 32], b: &[u8; 32]) -> Option<[u8; 32]> {
    let mut out = [0u8; 32];
    let mut carry: u16 = 0;
    for i in (0..32).rev() {
        let sum = a[i] as u16 + b[i] as u16 + carry;
        out[i] = (sum & 0xff) as u8;
        carry = sum >> 8;
    }
    if carry != 0 {
        None
    } else {
        Some(out)
    }
}

fn is_zero(bytes: &[u8]) -> bool {
    bytes.iter().all(|&b| b == 0)
}

fn write_u48_be(buf: &mut [u8], val: u64) {
    let b = val.to_be_bytes();
    buf[..6].copy_from_slice(&b[2..8]);
}

fn read_u48_be(buf: &[u8]) -> u64 {
    let mut full = [0u8; 8];
    full[2..8].copy_from_slice(&buf[..6]);
    u64::from_be_bytes(full)
}

fn validate_window(op_kind: OpKind, valid_from: u64, valid_until: u64) -> Result<(), ProtocolError> {
    if valid_from > U48_MAX || valid_until > U48_MAX {
        return Err(ProtocolError::new(
            "UINT_OVERFLOW",
            "validFrom/validUntil exceeds uint48",
        ));
    }
    if valid_from >= valid_until {
        return Err(ProtocolError::new(
            "INVALID_WINDOW",
            "validFrom must be strictly less than validUntil",
        ));
    }
    let span = valid_until - valid_from;
    let max_span = match op_kind {
        OpKind::Pay | OpKind::Void => ORDINARY_MAX_WINDOW_SEC,
        OpKind::Rotate | OpKind::StartRecovery | OpKind::CancelRecovery => MGMT_MAX_WINDOW_SEC,
    };
    if span > max_span {
        return Err(ProtocolError::new(
            "WINDOW_TOO_LONG",
            format!("Validity window {span}s exceeds max {max_span}s"),
        ));
    }
    Ok(())
}

/// Derive the canonical First-Release Ethereum L1 profileId:
/// `keccak256("BKVLT001:PROF" || canonicalJson(FIRST_RELEASE_PROFILE_SPEC))`.
pub fn derive_first_release_profile_id() -> [u8; 32] {
    let canonical_spec = concat!(
        r#"{"asset":"ETH","chainId":1,"maxLegs":8,"maxOpBytes":514,"#,
        r#""mgmtMaxWindowSec":604800,"ordinaryMaxWindowSec":3600,"#,
        r#""protocolMagic":"BKVLT001","publicKeyBytes":32,"recipientCallGas":30000,"#,
        r#""recoveryDelaySec":172800,"recoveryFinalizeWindowSec":604800,"#,
        r#""scheme":"FIPS-205-SLH-DSA-SHA2-128s-pure-empty-ctx","signatureBytes":7856,"#,
        r#""specVersion":1,"upgradeable":false,"vaultReimbursement":false}"#
    );
    let mut payload = Vec::with_capacity(DOMAIN_PROFILE_ID.len() + canonical_spec.len());
    payload.extend_from_slice(DOMAIN_PROFILE_ID);
    payload.extend_from_slice(canonical_spec.as_bytes());
    keccak256(&payload)
}

/// Encode a canonical BKVLT001 operation into raw bytes.
pub fn encode_operation(op: &Operation) -> Result<Vec<u8>, ProtocolError> {
    if op.chain_id == 0 {
        return Err(ProtocolError::new(
            "INVALID_CHAIN_ID",
            "chainId must be non-zero",
        ));
    }
    if is_zero(&op.vault) {
        return Err(ProtocolError::new(
            "INVALID_VAULT",
            "vault address must be non-zero",
        ));
    }
    if is_zero(&op.profile_id) {
        return Err(ProtocolError::new(
            "INVALID_PROFILE_ID",
            "profileId must be non-zero",
        ));
    }
    let op_kind = op.op_kind();
    validate_window(op_kind, op.valid_from, op.valid_until)?;

    let mut header = [0u8; HEADER_LEN];
    header[0..8].copy_from_slice(MAGIC_OP);
    header[8] = op_kind as u8;
    header[9..17].copy_from_slice(&op.chain_id.to_be_bytes());
    header[17..37].copy_from_slice(&op.vault);
    header[37..69].copy_from_slice(&op.profile_id);
    header[69..77].copy_from_slice(&op.key_epoch.to_be_bytes());
    header[77..85].copy_from_slice(&op.sequence.to_be_bytes());
    write_u48_be(&mut header[85..91], op.valid_from);
    write_u48_be(&mut header[91..97], op.valid_until);

    match &op.body {
        OperationBody::Pay { legs } => {
            if legs.len() < MIN_LEGS || legs.len() > MAX_LEGS {
                return Err(ProtocolError::new(
                    "INVALID_LEG_COUNT",
                    format!("PAY leg count must be 1..={MAX_LEGS}, got {}", legs.len()),
                ));
            }
            let mut out = Vec::with_capacity(HEADER_LEN + 1 + legs.len() * LEG_LEN);
            out.extend_from_slice(&header);
            out.push(legs.len() as u8);
            for (i, leg) in legs.iter().enumerate() {
                if is_zero(&leg.recipient) {
                    return Err(ProtocolError::new(
                        "ZERO_RECIPIENT",
                        format!("Leg {i} recipient cannot be zero address"),
                    ));
                }
                if leg.recipient == op.vault {
                    return Err(ProtocolError::new(
                        "SELF_RECIPIENT",
                        format!("Leg {i} recipient cannot be vault itself"),
                    ));
                }
                if is_zero(&leg.amount) {
                    return Err(ProtocolError::new(
                        "ZERO_AMOUNT",
                        format!("Leg {i} amount must be > 0"),
                    ));
                }
                out.extend_from_slice(&leg.recipient);
                out.extend_from_slice(&leg.amount);
            }
            Ok(out)
        }
        OperationBody::Void => Ok(header.to_vec()),
        OperationBody::Rotate {
            change_mask,
            new_daily_pk,
            new_recovery_pk,
        } => {
            if is_zero(new_daily_pk) || is_zero(new_recovery_pk) {
                return Err(ProtocolError::new(
                    "ZERO_KEY",
                    "ROTATE keys must be non-zero",
                ));
            }
            if new_daily_pk == new_recovery_pk {
                return Err(ProtocolError::new(
                    "DUPLICATE_KEYS",
                    "newDailyPk and newRecoveryPk must be distinct",
                ));
            }
            let mut out = Vec::with_capacity(ROTATE_LEN);
            out.extend_from_slice(&header);
            out.push(*change_mask as u8);
            out.extend_from_slice(new_daily_pk);
            out.extend_from_slice(new_recovery_pk);
            Ok(out)
        }
        OperationBody::StartRecovery {
            new_daily_pk,
            new_recovery_pk,
        } => {
            if is_zero(new_daily_pk) || is_zero(new_recovery_pk) {
                return Err(ProtocolError::new(
                    "ZERO_KEY",
                    "START_RECOVERY keys must be non-zero",
                ));
            }
            if new_daily_pk == new_recovery_pk {
                return Err(ProtocolError::new(
                    "DUPLICATE_KEYS",
                    "newDailyPk and newRecoveryPk must be distinct",
                ));
            }
            let mut out = Vec::with_capacity(START_RECOVERY_LEN);
            out.extend_from_slice(&header);
            out.extend_from_slice(new_daily_pk);
            out.extend_from_slice(new_recovery_pk);
            Ok(out)
        }
        OperationBody::CancelRecovery { pending_id } => {
            if is_zero(pending_id) {
                return Err(ProtocolError::new(
                    "ZERO_PENDING_ID",
                    "pendingId must be non-zero",
                ));
            }
            let mut out = Vec::with_capacity(CANCEL_RECOVERY_LEN);
            out.extend_from_slice(&header);
            out.extend_from_slice(pending_id);
            Ok(out)
        }
    }
}

/// Decode and strictly validate raw BKVLT001 bytes.
pub fn decode_operation(buf: &[u8]) -> Result<Operation, ProtocolError> {
    if buf.len() < HEADER_LEN || buf.len() > MAX_OP_LEN {
        return Err(ProtocolError::new(
            "INVALID_LENGTH",
            format!("Operation length {} outside [{HEADER_LEN}, {MAX_OP_LEN}]", buf.len()),
        ));
    }
    if &buf[0..8] != MAGIC_OP {
        return Err(ProtocolError::new("INVALID_MAGIC", "Expected magic BKVLT001"));
    }
    let op_kind = OpKind::from_u8(buf[8])?;
    let chain_id = u64::from_be_bytes(buf[9..17].try_into().unwrap());
    if chain_id == 0 {
        return Err(ProtocolError::new(
            "INVALID_CHAIN_ID",
            "chainId must be non-zero",
        ));
    }
    let vault: [u8; ADDRESS_LEN] = buf[17..37].try_into().unwrap();
    if is_zero(&vault) {
        return Err(ProtocolError::new(
            "INVALID_VAULT",
            "vault address must be non-zero",
        ));
    }
    let profile_id: [u8; BYTES32_LEN] = buf[37..69].try_into().unwrap();
    if is_zero(&profile_id) {
        return Err(ProtocolError::new(
            "INVALID_PROFILE_ID",
            "profileId must be non-zero",
        ));
    }
    let key_epoch = u64::from_be_bytes(buf[69..77].try_into().unwrap());
    let sequence = u64::from_be_bytes(buf[77..85].try_into().unwrap());
    let valid_from = read_u48_be(&buf[85..91]);
    let valid_until = read_u48_be(&buf[91..97]);
    validate_window(op_kind, valid_from, valid_until)?;

    let body = match op_kind {
        OpKind::Pay => {
            if buf.len() < MIN_PAY_LEN {
                return Err(ProtocolError::new("INVALID_LENGTH", "Truncated PAY operation"));
            }
            let count = buf[HEADER_LEN] as usize;
            if !(MIN_LEGS..=MAX_LEGS).contains(&count) {
                return Err(ProtocolError::new(
                    "INVALID_LEG_COUNT",
                    format!("PAY leg count {count} outside 1..={MAX_LEGS}"),
                ));
            }
            let expected = HEADER_LEN + 1 + count * LEG_LEN;
            if buf.len() != expected {
                return Err(ProtocolError::new(
                    "INVALID_LENGTH",
                    format!("PAY length {} != expected {expected}", buf.len()),
                ));
            }
            let mut legs = Vec::with_capacity(count);
            let mut off = HEADER_LEN + 1;
            for i in 0..count {
                let recipient: [u8; ADDRESS_LEN] = buf[off..off + 20].try_into().unwrap();
                let amount: [u8; BYTES32_LEN] = buf[off + 20..off + 52].try_into().unwrap();
                if is_zero(&recipient) {
                    return Err(ProtocolError::new(
                        "ZERO_RECIPIENT",
                        format!("Leg {i} recipient is zero address"),
                    ));
                }
                if recipient == vault {
                    return Err(ProtocolError::new(
                        "SELF_RECIPIENT",
                        format!("Leg {i} recipient is vault itself"),
                    ));
                }
                if is_zero(&amount) {
                    return Err(ProtocolError::new(
                        "ZERO_AMOUNT",
                        format!("Leg {i} amount is zero"),
                    ));
                }
                legs.push(PayLeg { recipient, amount });
                off += LEG_LEN;
            }
            OperationBody::Pay { legs }
        }
        OpKind::Void => {
            if buf.len() != VOID_LEN {
                return Err(ProtocolError::new(
                    "INVALID_LENGTH",
                    format!("VOID length {} != {VOID_LEN}", buf.len()),
                ));
            }
            OperationBody::Void
        }
        OpKind::Rotate => {
            if buf.len() != ROTATE_LEN {
                return Err(ProtocolError::new(
                    "INVALID_LENGTH",
                    format!("ROTATE length {} != {ROTATE_LEN}", buf.len()),
                ));
            }
            let change_mask = ChangeMask::from_u8(buf[HEADER_LEN])?;
            let new_daily_pk: [u8; PK_LEN] = buf[HEADER_LEN + 1..HEADER_LEN + 33].try_into().unwrap();
            let new_recovery_pk: [u8; PK_LEN] =
                buf[HEADER_LEN + 33..HEADER_LEN + 65].try_into().unwrap();
            if is_zero(&new_daily_pk) || is_zero(&new_recovery_pk) {
                return Err(ProtocolError::new("ZERO_KEY", "ROTATE keys must be non-zero"));
            }
            if new_daily_pk == new_recovery_pk {
                return Err(ProtocolError::new(
                    "DUPLICATE_KEYS",
                    "newDailyPk and newRecoveryPk must be distinct",
                ));
            }
            OperationBody::Rotate {
                change_mask,
                new_daily_pk,
                new_recovery_pk,
            }
        }
        OpKind::StartRecovery => {
            if buf.len() != START_RECOVERY_LEN {
                return Err(ProtocolError::new(
                    "INVALID_LENGTH",
                    format!("START_RECOVERY length {} != {START_RECOVERY_LEN}", buf.len()),
                ));
            }
            let new_daily_pk: [u8; PK_LEN] = buf[HEADER_LEN..HEADER_LEN + 32].try_into().unwrap();
            let new_recovery_pk: [u8; PK_LEN] =
                buf[HEADER_LEN + 32..HEADER_LEN + 64].try_into().unwrap();
            if is_zero(&new_daily_pk) || is_zero(&new_recovery_pk) {
                return Err(ProtocolError::new(
                    "ZERO_KEY",
                    "START_RECOVERY keys must be non-zero",
                ));
            }
            if new_daily_pk == new_recovery_pk {
                return Err(ProtocolError::new(
                    "DUPLICATE_KEYS",
                    "newDailyPk and newRecoveryPk must be distinct",
                ));
            }
            OperationBody::StartRecovery {
                new_daily_pk,
                new_recovery_pk,
            }
        }
        OpKind::CancelRecovery => {
            if buf.len() != CANCEL_RECOVERY_LEN {
                return Err(ProtocolError::new(
                    "INVALID_LENGTH",
                    format!("CANCEL_RECOVERY length {} != {CANCEL_RECOVERY_LEN}", buf.len()),
                ));
            }
            let pending_id: [u8; BYTES32_LEN] = buf[HEADER_LEN..HEADER_LEN + 32].try_into().unwrap();
            if is_zero(&pending_id) {
                return Err(ProtocolError::new(
                    "ZERO_PENDING_ID",
                    "pendingId must be non-zero",
                ));
            }
            OperationBody::CancelRecovery { pending_id }
        }
    };

    Ok(Operation {
        chain_id,
        vault,
        profile_id,
        key_epoch,
        sequence,
        valid_from,
        valid_until,
        body,
    })
}

/// Encode BKVPK001 possession proof message:
/// `"BKVPK001" (8B) || role (1B) || canonical ROTATE or START_RECOVERY bytes`.
pub fn encode_possession_message(role: KeyRole, op_bytes: &[u8]) -> Result<Vec<u8>, ProtocolError> {
    let decoded = decode_operation(op_bytes)?;
    match decoded.op_kind() {
        OpKind::Rotate | OpKind::StartRecovery => {}
        _ => {
            return Err(ProtocolError::new(
                "INVALID_POSSESSION_OP",
                "Possession proof only applies to ROTATE or START_RECOVERY",
            ))
        }
    }
    let mut out = Vec::with_capacity(POSSESSION_PREFIX_LEN + op_bytes.len());
    out.extend_from_slice(MAGIC_POSSESSION);
    out.push(role as u8);
    out.extend_from_slice(op_bytes);
    Ok(out)
}

/// Decode and validate a BKVPK001 possession proof message.
pub fn decode_possession_message(buf: &[u8]) -> Result<PossessionMessage, ProtocolError> {
    if buf.len() != POSSESSION_ROTATE_LEN && buf.len() != POSSESSION_START_RECOVERY_LEN {
        return Err(ProtocolError::new(
            "INVALID_LENGTH",
            format!("Unexpected possession message length {}", buf.len()),
        ));
    }
    if &buf[0..8] != MAGIC_POSSESSION {
        return Err(ProtocolError::new(
            "INVALID_MAGIC",
            "Expected magic BKVPK001",
        ));
    }
    let role = KeyRole::from_u8(buf[8])?;
    let op_bytes = buf[9..].to_vec();
    let operation = decode_operation(&op_bytes)?;
    match operation.op_kind() {
        OpKind::Rotate | OpKind::StartRecovery => {}
        _ => {
            return Err(ProtocolError::new(
                "INVALID_POSSESSION_OP",
                "Possession proof must wrap ROTATE or START_RECOVERY",
            ))
        }
    }
    Ok(PossessionMessage {
        role,
        op_bytes,
        operation,
    })
}

/// Encode BKVSE001 setup challenge message (never accepted onchain).
pub fn encode_setup_challenge(params: &SetupChallenge) -> Result<Vec<u8>, ProtocolError> {
    if params.chain_id == 0 {
        return Err(ProtocolError::new("INVALID_CHAIN_ID", "chainId must be non-zero"));
    }
    if is_zero(&params.factory) {
        return Err(ProtocolError::new("INVALID_FACTORY", "factory must be non-zero"));
    }
    if is_zero(&params.profile_id) {
        return Err(ProtocolError::new("INVALID_PROFILE_ID", "profileId must be non-zero"));
    }
    if is_zero(&params.vault) {
        return Err(ProtocolError::new("INVALID_VAULT", "vault must be non-zero"));
    }
    if is_zero(&params.daily_pk) || is_zero(&params.recovery_pk) {
        return Err(ProtocolError::new("ZERO_KEY", "setup keys must be non-zero"));
    }
    if params.daily_pk == params.recovery_pk {
        return Err(ProtocolError::new("DUPLICATE_KEYS", "dailyPk and recoveryPk must be distinct"));
    }
    if is_zero(&params.challenge) {
        return Err(ProtocolError::new("ZERO_CHALLENGE", "challenge must be non-zero"));
    }

    let mut out = Vec::with_capacity(SETUP_LEN);
    out.extend_from_slice(MAGIC_SETUP);
    out.extend_from_slice(&params.chain_id.to_be_bytes());
    out.extend_from_slice(&params.factory);
    out.extend_from_slice(&params.profile_id);
    out.extend_from_slice(&params.vault);
    out.extend_from_slice(&params.daily_pk);
    out.extend_from_slice(&params.recovery_pk);
    out.extend_from_slice(&params.challenge);
    out.push(params.role as u8);
    Ok(out)
}

/// Decode and validate BKVSE001 setup challenge bytes.
pub fn decode_setup_challenge(buf: &[u8]) -> Result<SetupChallenge, ProtocolError> {
    if buf.len() != SETUP_LEN {
        return Err(ProtocolError::new(
            "INVALID_LENGTH",
            format!("Setup challenge length {} != {SETUP_LEN}", buf.len()),
        ));
    }
    if &buf[0..8] != MAGIC_SETUP {
        return Err(ProtocolError::new("INVALID_MAGIC", "Expected magic BKVSE001"));
    }
    let chain_id = u64::from_be_bytes(buf[8..16].try_into().unwrap());
    if chain_id == 0 {
        return Err(ProtocolError::new("INVALID_CHAIN_ID", "chainId must be non-zero"));
    }
    let factory: [u8; 20] = buf[16..36].try_into().unwrap();
    if is_zero(&factory) {
        return Err(ProtocolError::new("INVALID_FACTORY", "factory must be non-zero"));
    }
    let profile_id: [u8; 32] = buf[36..68].try_into().unwrap();
    if is_zero(&profile_id) {
        return Err(ProtocolError::new("INVALID_PROFILE_ID", "profileId must be non-zero"));
    }
    let vault: [u8; 20] = buf[68..88].try_into().unwrap();
    if is_zero(&vault) {
        return Err(ProtocolError::new("INVALID_VAULT", "vault must be non-zero"));
    }
    let daily_pk: [u8; 32] = buf[88..120].try_into().unwrap();
    let recovery_pk: [u8; 32] = buf[120..152].try_into().unwrap();
    if is_zero(&daily_pk) || is_zero(&recovery_pk) {
        return Err(ProtocolError::new("ZERO_KEY", "setup keys must be non-zero"));
    }
    if daily_pk == recovery_pk {
        return Err(ProtocolError::new("DUPLICATE_KEYS", "dailyPk and recoveryPk must be distinct"));
    }
    let challenge: [u8; 32] = buf[152..184].try_into().unwrap();
    if is_zero(&challenge) {
        return Err(ProtocolError::new("ZERO_CHALLENGE", "challenge must be non-zero"));
    }
    let role = KeyRole::from_u8(buf[184])?;
    Ok(SetupChallenge {
        chain_id,
        factory,
        profile_id,
        vault,
        daily_pk,
        recovery_pk,
        challenge,
        role,
    })
}

/// Domain-separated operation ID: `keccak256("BKVLT001:OPID" || opBytes)`.
pub fn compute_operation_id(op_bytes: &[u8]) -> Result<[u8; 32], ProtocolError> {
    decode_operation(op_bytes)?;
    let mut payload = Vec::with_capacity(DOMAIN_OP_ID.len() + op_bytes.len());
    payload.extend_from_slice(DOMAIN_OP_ID);
    payload.extend_from_slice(op_bytes);
    Ok(keccak256(&payload))
}

/// Domain-separated recovery pendingId:
/// `keccak256("BKVLT001:PEND" || vault(20B) || startEpoch(8B) || startSeq(8B) || opBytes)`.
pub fn compute_pending_id(
    vault: &[u8; ADDRESS_LEN],
    start_epoch: u64,
    start_seq: u64,
    op_bytes: &[u8],
) -> Result<[u8; 32], ProtocolError> {
    let decoded = decode_operation(op_bytes)?;
    if decoded.op_kind() != OpKind::StartRecovery {
        return Err(ProtocolError::new(
            "INVALID_OP_KIND",
            "pendingId requires START_RECOVERY operation",
        ));
    }
    let mut payload = Vec::with_capacity(DOMAIN_PENDING_ID.len() + 20 + 8 + 8 + op_bytes.len());
    payload.extend_from_slice(DOMAIN_PENDING_ID);
    payload.extend_from_slice(vault);
    payload.extend_from_slice(&start_epoch.to_be_bytes());
    payload.extend_from_slice(&start_seq.to_be_bytes());
    payload.extend_from_slice(op_bytes);
    Ok(keccak256(&payload))
}

/// Key fingerprint: `keccak256(pk32)`.
pub fn compute_key_fingerprint(pk: &[u8; PK_LEN]) -> [u8; 32] {
    keccak256(pk)
}
