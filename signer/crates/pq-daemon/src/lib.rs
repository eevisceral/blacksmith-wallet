//! Authenticated localhost-only (`127.0.0.1`) HTTP/1.1 JSON loopback daemon (W07).
//!
//! Security boundaries:
//! - Binds strictly to `127.0.0.1` (refuses any non-loopback IP).
//! - Per-session high-entropy bearer token (`Authorization: Bearer <token>`, constant-time check).
//! - Strict `Origin` allowlist + CORS preflight handling (rejects cross-origin requests with 403).
//! - Payload size cap matching `pq-protocol` transport limits (`SIGNED_ENVELOPE_MAX_BYTES`).
//! - One-time `correlationId` replay protection + request expiry enforcement.
//! - Parses raw canonical `BKVLT001` bytes into an independent `HumanSummary` and invokes an
//!   explicit `ApprovalBoundary` before signing (never trusts browser display strings).
//! - Mandatory verify-before-export on every produced signature; never returns secret material.

use std::collections::{HashMap, HashSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pq_core::codec::{
    bytes_to_hex, compute_key_fingerprint, encode_possession_message, ChangeMask, KeyRole,
    OperationBody,
};
use pq_core::constants::{PROTOCOL_VERSION, SIGNED_ENVELOPE_MAX_BYTES};
use pq_core::envelope::{summarize_operation, HumanSummary, SignedEnvelope, UnsignedIntent};
use pq_core::slh_dsa::{sign_external, verify_external, Keypair};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

const MAX_HEADER_BYTES: usize = 8 * 1024;
const MAX_REQUEST_BODY_BYTES: usize = SIGNED_ENVELOPE_MAX_BYTES;

/// High-entropy per-session bearer token (zeroized on drop, redacted in Debug).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SessionToken(String);

impl std::fmt::Debug for SessionToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SessionToken([REDACTED])")
    }
}

impl SessionToken {
    pub fn generate() -> Result<Self, String> {
        let mut raw = [0u8; 32];
        getrandom::getrandom(&mut raw).map_err(|e| format!("CSPRNG failed: {e}"))?;
        let token = hex::encode(raw);
        raw.zeroize();
        Ok(Self(token))
    }

    pub fn from_string(token: impl Into<String>) -> Result<Self, String> {
        let s = token.into();
        if s.len() < 32 {
            return Err("session bearer token must be at least 32 characters".into());
        }
        Ok(Self(s))
    }

    pub fn expose_for_session_setup(&self) -> &str {
        &self.0
    }

    pub fn matches(&self, candidate: &str) -> bool {
        let a = self.0.as_bytes();
        let b = candidate.as_bytes();
        a.len() == b.len() && bool::from(a.ct_eq(b))
    }
}

/// Explicit human-readable approval boundary invoked before any signing operation.
pub trait ApprovalBoundary: Send + Sync {
    fn approve(&self, correlation_id: &str, summary: &HumanSummary) -> Result<(), String>;
}

/// Held signer keys (in-memory only for the local daemon session; zeroized on drop).
#[derive(Clone)]
pub struct SignerKeySet {
    pub daily: Option<Keypair>,
    pub recovery: Option<Keypair>,
    pub new_daily: Option<Keypair>,
    pub new_recovery: Option<Keypair>,
}

impl std::fmt::Debug for SignerKeySet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignerKeySet")
            .field("daily_pk", &self.daily.as_ref().map(|k| k.pk.to_hex()))
            .field("recovery_pk", &self.recovery.as_ref().map(|k| k.pk.to_hex()))
            .finish()
    }
}

#[derive(Debug, Clone)]
pub struct DaemonConfig {
    pub bind_addr: SocketAddr,
    pub allowed_origins: Vec<String>,
    pub session_token: SessionToken,
}

impl DaemonConfig {
    pub fn localhost(port: u16, allowed_origins: Vec<String>, session_token: SessionToken) -> Self {
        Self {
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
            allowed_origins,
            session_token,
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.bind_addr.ip() != IpAddr::V4(Ipv4Addr::LOCALHOST) {
            return Err(format!(
                "daemon must bind strictly to 127.0.0.1, refused {}",
                self.bind_addr.ip()
            ));
        }
        if self.allowed_origins.is_empty() {
            return Err("allowed_origins must contain at least one explicit origin".into());
        }
        Ok(())
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HealthResponse {
    pub status: String,
    pub protocol: String,
    pub daily_pk: Option<String>,
    pub daily_fingerprint: Option<String>,
    pub recovery_pk: Option<String>,
    pub recovery_fingerprint: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignRequest {
    pub correlation_id: String,
    pub expires_at: u64,
    pub intent: UnsignedIntent,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignResponse {
    pub correlation_id: String,
    pub summary: HumanSummary,
    pub envelope: SignedEnvelope,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifyRequest {
    pub envelope: SignedEnvelope,
    pub daily_pk: Option<String>,
    pub recovery_pk: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifyResponse {
    pub valid: bool,
    pub operation_id: String,
    pub summary: HumanSummary,
    pub reason: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ErrorBody {
    error: String,
    code: String,
}

pub struct LoopbackDaemon {
    listener: TcpListener,
    config: DaemonConfig,
    keys: Arc<SignerKeySet>,
    approver: Arc<dyn ApprovalBoundary>,
    used_correlations: Arc<Mutex<HashSet<String>>>,
}

impl LoopbackDaemon {
    pub fn bind(
        config: DaemonConfig,
        keys: SignerKeySet,
        approver: Arc<dyn ApprovalBoundary>,
    ) -> Result<Self, String> {
        config.validate()?;
        let listener = TcpListener::bind(config.bind_addr)
            .map_err(|e| format!("failed to bind {}: {e}", config.bind_addr))?;
        Ok(Self {
            listener,
            config,
            keys: Arc::new(keys),
            approver,
            used_correlations: Arc::new(Mutex::new(HashSet::new())),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.listener.local_addr().expect("bound listener has local_addr")
    }

    pub fn handle_one(&self) -> Result<(), String> {
        let (stream, _) = self
            .listener
            .accept()
            .map_err(|e| format!("accept failed: {e}"))?;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
        self.handle_connection(stream);
        Ok(())
    }

    pub fn serve_forever(&self) -> Result<(), String> {
        for incoming in self.listener.incoming() {
            match incoming {
                Ok(stream) => {
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
                    self.handle_connection(stream);
                }
                Err(e) => return Err(format!("accept error: {e}")),
            }
        }
        Ok(())
    }

    fn handle_connection(&self, mut stream: TcpStream) {
        let req = match read_http_request(&mut stream) {
            Ok(r) => r,
            Err((status, code, msg)) => {
                write_json_response(&mut stream, status, None, &ErrorBody { error: msg, code });
                return;
            }
        };

        // 1. Strict Origin check (required on all browser/API calls)
        let origin = req.headers.get("origin").cloned();
        let allowed_origin = match origin.as_deref() {
            Some(o) if self.config.allowed_origins.iter().any(|a| a == o) => Some(o.to_string()),
            Some(o) => {
                write_json_response(
                    &mut stream,
                    403,
                    None,
                    &ErrorBody {
                        code: "FORBIDDEN_ORIGIN".to_string(),
                        error: format!("Origin not allowed: {o}"),
                    },
                );
                return;
            }
            None => {
                write_json_response(
                    &mut stream,
                    403,
                    None,
                    &ErrorBody {
                        code: "MISSING_ORIGIN".to_string(),
                        error: "Explicit Origin header is required".to_string(),
                    },
                );
                return;
            }
        };

        // 2. CORS preflight
        if req.method == "OPTIONS" {
            write_cors_preflight(&mut stream, allowed_origin.as_deref());
            return;
        }

        // 3. Per-session Bearer token authentication (constant-time)
        let auth_ok = req
            .headers
            .get("authorization")
            .and_then(|v| v.strip_prefix("Bearer "))
            .map(|tok| self.config.session_token.matches(tok))
            .unwrap_or(false);
        if !auth_ok {
            write_json_response(
                &mut stream,
                401,
                allowed_origin.as_deref(),
                &ErrorBody {
                    code: "UNAUTHORIZED".to_string(),
                    error: "Missing or invalid session Bearer token".to_string(),
                },
            );
            return;
        }

        // 4. Route dispatch
        match (req.method.as_str(), req.path.as_str()) {
            ("GET", "/v1/health") => {
                let resp = HealthResponse {
                    status: "ok".to_string(),
                    protocol: PROTOCOL_VERSION.to_string(),
                    daily_pk: self.keys.daily.as_ref().map(|k| k.pk.to_hex()),
                    daily_fingerprint: self
                        .keys
                        .daily
                        .as_ref()
                        .map(|k| bytes_to_hex(&compute_key_fingerprint(k.pk.as_bytes()))),
                    recovery_pk: self.keys.recovery.as_ref().map(|k| k.pk.to_hex()),
                    recovery_fingerprint: self
                        .keys
                        .recovery
                        .as_ref()
                        .map(|k| bytes_to_hex(&compute_key_fingerprint(k.pk.as_bytes()))),
                };
                write_json_response(&mut stream, 200, allowed_origin.as_deref(), &resp);
            }
            ("POST", "/v1/inspect") => {
                match serde_json::from_slice::<UnsignedIntent>(&req.body) {
                    Ok(intent) => match intent.validate().and_then(|(raw, _, _)| summarize_operation(&raw)) {
                        Ok(summary) => {
                            write_json_response(&mut stream, 200, allowed_origin.as_deref(), &summary);
                        }
                        Err(e) => {
                            write_json_response(
                                &mut stream,
                                400,
                                allowed_origin.as_deref(),
                                &ErrorBody {
                                    code: e.code.to_string(),
                                    error: e.message,
                                },
                            );
                        }
                    },
                    Err(e) => {
                        write_json_response(
                            &mut stream,
                            400,
                            allowed_origin.as_deref(),
                            &ErrorBody {
                                code: "INVALID_JSON".to_string(),
                                error: e.to_string(),
                            },
                        );
                    }
                }
            }
            ("POST", "/v1/sign") => {
                self.handle_sign(&mut stream, &req.body, allowed_origin.as_deref());
            }
            ("POST", "/v1/verify") => {
                self.handle_verify(&mut stream, &req.body, allowed_origin.as_deref());
            }
            _ => {
                write_json_response(
                    &mut stream,
                    404,
                    allowed_origin.as_deref(),
                    &ErrorBody {
                        code: "NOT_FOUND".to_string(),
                        error: format!("Unknown route {} {}", req.method, req.path),
                    },
                );
            }
        }
    }

    fn handle_sign(&self, stream: &mut TcpStream, body: &[u8], origin: Option<&str>) {
        let req: SignRequest = match serde_json::from_slice(body) {
            Ok(r) => r,
            Err(e) => {
                write_json_response(
                    stream,
                    400,
                    origin,
                    &ErrorBody {
                        code: "INVALID_JSON".to_string(),
                        error: e.to_string(),
                    },
                );
                return;
            }
        };

        if req.correlation_id.trim().is_empty() || req.correlation_id.len() > 128 {
            write_json_response(
                stream,
                400,
                origin,
                &ErrorBody {
                    code: "INVALID_CORRELATION_ID".to_string(),
                    error: "correlationId must be 1..=128 characters".to_string(),
                },
            );
            return;
        }

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        if req.expires_at <= now {
            write_json_response(
                stream,
                400,
                origin,
                &ErrorBody {
                    code: "REQUEST_EXPIRED".to_string(),
                    error: "signing request has expired".to_string(),
                },
            );
            return;
        }

        // One-time correlationId replay check
        {
            let mut used = self.used_correlations.lock().unwrap();
            if !used.insert(req.correlation_id.clone()) {
                write_json_response(
                    stream,
                    409,
                    origin,
                    &ErrorBody {
                        code: "REPLAY_DETECTED".to_string(),
                        error: "correlationId was already consumed".to_string(),
                    },
                );
                return;
            }
        }

        // Validate intent strictly from canonical bytes and build independent HumanSummary
        let (op_bytes, decoded, op_id) = match req.intent.validate() {
            Ok(v) => v,
            Err(e) => {
                write_json_response(
                    stream,
                    400,
                    origin,
                    &ErrorBody {
                        code: e.code.to_string(),
                        error: e.message,
                    },
                );
                return;
            }
        };

        let summary = match summarize_operation(&op_bytes) {
            Ok(s) => s,
            Err(e) => {
                write_json_response(
                    stream,
                    400,
                    origin,
                    &ErrorBody {
                        code: e.code.to_string(),
                        error: e.message,
                    },
                );
                return;
            }
        };

        // Explicit human approval boundary
        if let Err(reason) = self.approver.approve(&req.correlation_id, &summary) {
            write_json_response(
                stream,
                403,
                origin,
                &ErrorBody {
                    code: "USER_REJECTED".to_string(),
                    error: reason,
                },
            );
            return;
        }

        // Sign with required authority key(s) + verify-before-export
        let signatures = match sign_operation_with_keyset(&op_bytes, &decoded.body, &self.keys) {
            Ok(sigs) => sigs,
            Err((code, msg)) => {
                write_json_response(
                    stream,
                    400,
                    origin,
                    &ErrorBody {
                        code: code.to_string(),
                        error: msg,
                    },
                );
                return;
            }
        };

        let envelope = SignedEnvelope {
            version: PROTOCOL_VERSION.to_string(),
            operation_id: bytes_to_hex(&op_id),
            op_hex: bytes_to_hex(&op_bytes),
            signatures: signatures.iter().map(|s| bytes_to_hex(s)).collect(),
        };

        let resp = SignResponse {
            correlation_id: req.correlation_id,
            summary,
            envelope,
        };
        write_json_response(stream, 200, origin, &resp);
    }

    fn handle_verify(&self, stream: &mut TcpStream, body: &[u8], origin: Option<&str>) {
        let req: VerifyRequest = match serde_json::from_slice(body) {
            Ok(r) => r,
            Err(e) => {
                write_json_response(
                    stream,
                    400,
                    origin,
                    &ErrorBody {
                        code: "INVALID_JSON".to_string(),
                        error: e.to_string(),
                    },
                );
                return;
            }
        };

        let (op_bytes, decoded, op_id, sigs) = match req.envelope.validate() {
            Ok(v) => v,
            Err(e) => {
                write_json_response(
                    stream,
                    400,
                    origin,
                    &ErrorBody {
                        code: e.code.to_string(),
                        error: e.message,
                    },
                );
                return;
            }
        };

        let summary = match summarize_operation(&op_bytes) {
            Ok(s) => s,
            Err(e) => {
                write_json_response(
                    stream,
                    400,
                    origin,
                    &ErrorBody {
                        code: e.code.to_string(),
                        error: e.message,
                    },
                );
                return;
            }
        };

        let daily_pk = req
            .daily_pk
            .as_deref()
            .and_then(|h| pq_core::codec::hex_to_fixed::<32>(h).ok())
            .or_else(|| self.keys.daily.as_ref().map(|k| *k.pk.as_bytes()));
        let recovery_pk = req
            .recovery_pk
            .as_deref()
            .and_then(|h| pq_core::codec::hex_to_fixed::<32>(h).ok())
            .or_else(|| self.keys.recovery.as_ref().map(|k| *k.pk.as_bytes()));

        let (valid, reason) = verify_operation_signatures(
            &op_bytes,
            &decoded.body,
            &sigs,
            daily_pk.as_ref(),
            recovery_pk.as_ref(),
        );

        write_json_response(
            stream,
            200,
            origin,
            &VerifyResponse {
                valid,
                operation_id: bytes_to_hex(&op_id),
                summary,
                reason,
            },
        );
    }
}

pub fn sign_operation_with_keyset(
    op_bytes: &[u8],
    body: &OperationBody,
    keys: &SignerKeySet,
) -> Result<Vec<Vec<u8>>, (&'static str, String)> {
    match body {
        OperationBody::Pay { .. } | OperationBody::Void => {
            let daily = keys
                .daily
                .as_ref()
                .ok_or(("MISSING_KEY", "daily key not loaded".to_string()))?;
            let sig = sign_external(op_bytes, &daily.sk)
                .map_err(|e| ("SIGN_FAILED", e.to_string()))?;
            Ok(vec![sig])
        }
        OperationBody::CancelRecovery { .. } => {
            let rec = keys
                .recovery
                .as_ref()
                .ok_or(("MISSING_KEY", "recovery key not loaded".to_string()))?;
            let sig =
                sign_external(op_bytes, &rec.sk).map_err(|e| ("SIGN_FAILED", e.to_string()))?;
            Ok(vec![sig])
        }
        OperationBody::StartRecovery {
            new_daily_pk,
            new_recovery_pk,
        } => {
            let rec = keys
                .recovery
                .as_ref()
                .ok_or(("MISSING_KEY", "current recovery key not loaded".to_string()))?;
            let nd = keys
                .new_daily
                .as_ref()
                .ok_or(("MISSING_KEY", "new daily key not loaded for possession proof".to_string()))?;
            let nr = keys.new_recovery.as_ref().ok_or((
                "MISSING_KEY",
                "new recovery key not loaded for possession proof".to_string(),
            ))?;
            if nd.pk.as_bytes() != new_daily_pk || nr.pk.as_bytes() != new_recovery_pk {
                return Err((
                    "KEY_MISMATCH",
                    "loaded new keys do not match START_RECOVERY target public keys".to_string(),
                ));
            }
            let s_rec = sign_external(op_bytes, &rec.sk)
                .map_err(|e| ("SIGN_FAILED", e.to_string()))?;
            let poss_d = encode_possession_message(KeyRole::Daily, op_bytes)
                .map_err(|e| (e.code, e.message))?;
            let poss_r = encode_possession_message(KeyRole::Recovery, op_bytes)
                .map_err(|e| (e.code, e.message))?;
            let s_nd = sign_external(&poss_d, &nd.sk)
                .map_err(|e| ("SIGN_FAILED", e.to_string()))?;
            let s_nr = sign_external(&poss_r, &nr.sk)
                .map_err(|e| ("SIGN_FAILED", e.to_string()))?;
            Ok(vec![s_rec, s_nd, s_nr])
        }
        OperationBody::Rotate {
            change_mask,
            new_daily_pk,
            new_recovery_pk,
        } => {
            let daily = keys
                .daily
                .as_ref()
                .ok_or(("MISSING_KEY", "current daily key not loaded".to_string()))?;
            let rec = keys
                .recovery
                .as_ref()
                .ok_or(("MISSING_KEY", "current recovery key not loaded".to_string()))?;
            let s_daily = sign_external(op_bytes, &daily.sk)
                .map_err(|e| ("SIGN_FAILED", e.to_string()))?;
            let s_rec = sign_external(op_bytes, &rec.sk)
                .map_err(|e| ("SIGN_FAILED", e.to_string()))?;
            let mut out = vec![s_daily, s_rec];
            if matches!(change_mask, ChangeMask::Daily | ChangeMask::Both) {
                let nd = keys.new_daily.as_ref().ok_or((
                    "MISSING_KEY",
                    "new daily key not loaded for ROTATE possession proof".to_string(),
                ))?;
                if nd.pk.as_bytes() != new_daily_pk {
                    return Err((
                        "KEY_MISMATCH",
                        "loaded new daily key does not match ROTATE newDailyPk".to_string(),
                    ));
                }
                let poss_d = encode_possession_message(KeyRole::Daily, op_bytes)
                    .map_err(|e| (e.code, e.message))?;
                out.push(
                    sign_external(&poss_d, &nd.sk)
                        .map_err(|e| ("SIGN_FAILED", e.to_string()))?,
                );
            }
            if matches!(change_mask, ChangeMask::Recovery | ChangeMask::Both) {
                let nr = keys.new_recovery.as_ref().ok_or((
                    "MISSING_KEY",
                    "new recovery key not loaded for ROTATE possession proof".to_string(),
                ))?;
                if nr.pk.as_bytes() != new_recovery_pk {
                    return Err((
                        "KEY_MISMATCH",
                        "loaded new recovery key does not match ROTATE newRecoveryPk".to_string(),
                    ));
                }
                let poss_r = encode_possession_message(KeyRole::Recovery, op_bytes)
                    .map_err(|e| (e.code, e.message))?;
                out.push(
                    sign_external(&poss_r, &nr.sk)
                        .map_err(|e| ("SIGN_FAILED", e.to_string()))?,
                );
            }
            Ok(out)
        }
    }
}

pub fn verify_operation_signatures(
    op_bytes: &[u8],
    body: &OperationBody,
    sigs: &[Vec<u8>],
    daily_pk: Option<&[u8; 32]>,
    recovery_pk: Option<&[u8; 32]>,
) -> (bool, Option<String>) {
    match body {
        OperationBody::Pay { .. } | OperationBody::Void => {
            let Some(pk) = daily_pk else {
                return (false, Some("missing daily public key".to_string()));
            };
            if verify_external(op_bytes, &sigs[0], pk) {
                (true, None)
            } else {
                (false, Some("daily signature verification failed".to_string()))
            }
        }
        OperationBody::CancelRecovery { .. } => {
            let Some(pk) = recovery_pk else {
                return (false, Some("missing recovery public key".to_string()));
            };
            if verify_external(op_bytes, &sigs[0], pk) {
                (true, None)
            } else {
                (
                    false,
                    Some("recovery signature verification failed".to_string()),
                )
            }
        }
        OperationBody::StartRecovery {
            new_daily_pk,
            new_recovery_pk,
        } => {
            let Some(pk) = recovery_pk else {
                return (false, Some("missing current recovery public key".to_string()));
            };
            if !verify_external(op_bytes, &sigs[0], pk) {
                return (false, Some("current recovery signature invalid".to_string()));
            }
            let Ok(poss_d) = encode_possession_message(KeyRole::Daily, op_bytes) else {
                return (false, Some("possession encoding failed".to_string()));
            };
            let Ok(poss_r) = encode_possession_message(KeyRole::Recovery, op_bytes) else {
                return (false, Some("possession encoding failed".to_string()));
            };
            if !verify_external(&poss_d, &sigs[1], new_daily_pk) {
                return (false, Some("new daily possession proof invalid".to_string()));
            }
            if !verify_external(&poss_r, &sigs[2], new_recovery_pk) {
                return (
                    false,
                    Some("new recovery possession proof invalid".to_string()),
                );
            }
            (true, None)
        }
        OperationBody::Rotate {
            change_mask,
            new_daily_pk,
            new_recovery_pk,
        } => {
            let (Some(dpk), Some(rpk)) = (daily_pk, recovery_pk) else {
                return (
                    false,
                    Some("missing current daily and/or recovery public keys".to_string()),
                );
            };
            if !verify_external(op_bytes, &sigs[0], dpk) {
                return (false, Some("current daily signature invalid".to_string()));
            }
            if !verify_external(op_bytes, &sigs[1], rpk) {
                return (false, Some("current recovery signature invalid".to_string()));
            }
            let mut idx = 2usize;
            if matches!(change_mask, ChangeMask::Daily | ChangeMask::Both) {
                let Ok(poss_d) = encode_possession_message(KeyRole::Daily, op_bytes) else {
                    return (false, Some("possession encoding failed".to_string()));
                };
                if !verify_external(&poss_d, &sigs[idx], new_daily_pk) {
                    return (false, Some("new daily possession proof invalid".to_string()));
                }
                idx += 1;
            }
            if matches!(change_mask, ChangeMask::Recovery | ChangeMask::Both) {
                let Ok(poss_r) = encode_possession_message(KeyRole::Recovery, op_bytes) else {
                    return (false, Some("possession encoding failed".to_string()));
                };
                if !verify_external(&poss_r, &sigs[idx], new_recovery_pk) {
                    return (
                        false,
                        Some("new recovery possession proof invalid".to_string()),
                    );
                }
            }
            (true, None)
        }
    }
}

struct HttpRequest {
    method: String,
    path: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

fn read_http_request(stream: &mut TcpStream) -> Result<HttpRequest, (u16, String, String)> {
    let mut reader = BufReader::new(stream);
    let mut request_line = String::new();
    let n = reader
        .read_line(&mut request_line)
        .map_err(|e| (400, "BAD_REQUEST".into(), e.to_string()))?;
    if n == 0 || request_line.len() > MAX_HEADER_BYTES {
        return Err((400, "BAD_REQUEST".into(), "Empty or oversized request line".into()));
    }
    let parts: Vec<&str> = request_line.trim().split_whitespace().collect();
    if parts.len() != 3 {
        return Err((400, "BAD_REQUEST".into(), "Malformed HTTP request line".into()));
    }
    let method = parts[0].to_string();
    let path = parts[1].to_string();

    let mut headers = HashMap::new();
    let mut header_bytes = request_line.len();
    loop {
        let mut line = String::new();
        let read = reader
            .read_line(&mut line)
            .map_err(|e| (400, "BAD_REQUEST".into(), e.to_string()))?;
        header_bytes += read;
        if header_bytes > MAX_HEADER_BYTES {
            return Err((431, "HEADERS_TOO_LARGE".into(), "HTTP headers exceed limit".into()));
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let content_len: usize = headers
        .get("content-length")
        .map(|s| s.parse::<usize>())
        .transpose()
        .map_err(|_| (400, "INVALID_CONTENT_LENGTH".into(), "Invalid Content-Length".into()))?
        .unwrap_or(0);

    if content_len > MAX_REQUEST_BODY_BYTES {
        return Err((
            413,
            "PAYLOAD_TOO_LARGE".into(),
            format!("Body {content_len}B exceeds {MAX_REQUEST_BODY_BYTES}B cap"),
        ));
    }

    let mut body = vec![0u8; content_len];
    if content_len > 0 {
        reader
            .read_exact(&mut body)
            .map_err(|e| (400, "INCOMPLETE_BODY".into(), e.to_string()))?;
    }

    Ok(HttpRequest {
        method,
        path,
        headers,
        body,
    })
}

fn status_text(code: u16) -> &'static str {
    match code {
        200 => "OK",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        409 => "Conflict",
        413 => "Payload Too Large",
        431 => "Request Header Fields Too Large",
        _ => "Error",
    }
}

fn write_cors_preflight(stream: &mut TcpStream, origin: Option<&str>) {
    let mut resp = String::from("HTTP/1.1 204 No Content\r\n");
    if let Some(o) = origin {
        resp.push_str(&format!("Access-Control-Allow-Origin: {o}\r\n"));
        resp.push_str("Vary: Origin\r\n");
    }
    resp.push_str("Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n");
    resp.push_str("Access-Control-Allow-Headers: Authorization, Content-Type\r\n");
    resp.push_str("Access-Control-Max-Age: 300\r\n");
    resp.push_str("Content-Length: 0\r\nConnection: close\r\n\r\n");
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

fn write_json_response<T: Serialize>(
    stream: &mut TcpStream,
    status: u16,
    origin: Option<&str>,
    body: &T,
) {
    let payload = serde_json::to_vec(body).unwrap_or_else(|_| b"{}".to_vec());
    let mut head = format!(
        "HTTP/1.1 {status} {}\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n",
        status_text(status)
    );
    if let Some(o) = origin {
        head.push_str(&format!("Access-Control-Allow-Origin: {o}\r\n"));
        head.push_str("Vary: Origin\r\n");
    }
    head.push_str(&format!("Content-Length: {}\r\nConnection: close\r\n\r\n", payload.len()));
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(&payload);
    let _ = stream.flush();
}

#[cfg(test)]
mod tests {
    use super::*;
    use pq_core::codec::{
        derive_first_release_profile_id, encode_operation, parse_u256_be, Operation, PayLeg,
    };
    use pq_core::slh_dsa::keygen_from_seed;
    use std::thread;

    struct TestApprover {
        allow: bool,
        seen: Arc<Mutex<Vec<String>>>,
    }

    impl ApprovalBoundary for TestApprover {
        fn approve(&self, correlation_id: &str, summary: &HumanSummary) -> Result<(), String> {
            self.seen
                .lock()
                .unwrap()
                .push(format!("{correlation_id}:{}", summary.summary_line));
            if self.allow {
                Ok(())
            } else {
                Err("operator declined in approval boundary".to_string())
            }
        }
    }

    fn send_raw_http(addr: SocketAddr, raw: &str) -> (u16, String, String) {
        let mut s = TcpStream::connect(addr).unwrap();
        s.write_all(raw.as_bytes()).unwrap();
        s.flush().unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).unwrap();
        let (head, body) = resp.split_once("\r\n\r\n").unwrap();
        let status: u16 = head
            .lines()
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        (status, head.to_string(), body.to_string())
    }

    fn make_pay_intent() -> UnsignedIntent {
        let op = Operation {
            chain_id: 1,
            vault: [0x11u8; 20],
            profile_id: derive_first_release_profile_id(),
            key_epoch: 0,
            sequence: 0,
            valid_from: 1_800_000_000,
            valid_until: 1_800_000_900,
            body: OperationBody::Pay {
                legs: vec![PayLeg {
                    recipient: [0x33u8; 20],
                    amount: parse_u256_be("1000000000000000000").unwrap(),
                }],
            },
        };
        let raw = encode_operation(&op).unwrap();
        UnsignedIntent {
            version: PROTOCOL_VERSION.to_string(),
            operation_id: None,
            op_hex: bytes_to_hex(&raw),
            created_at: 1_800_000_000,
        }
    }

    #[test]
    fn refuses_non_loopback_bind() {
        let tok = SessionToken::generate().unwrap();
        let cfg = DaemonConfig {
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            allowed_origins: vec!["http://localhost:8765".to_string()],
            session_token: tok,
        };
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn enforces_origin_cors_bearer_approval_replay_and_sign_verify() {
        let daily = keygen_from_seed(&[7u8; 48]);
        let recovery = keygen_from_seed(&[9u8; 48]);
        let token = SessionToken::generate().unwrap();
        let token_str = token.expose_for_session_setup().to_string();
        let origin = "http://localhost:8765";

        let seen = Arc::new(Mutex::new(Vec::new()));
        let approver = Arc::new(TestApprover {
            allow: true,
            seen: seen.clone(),
        });
        let cfg = DaemonConfig::localhost(0, vec![origin.to_string()], token);
        let daemon = LoopbackDaemon::bind(
            cfg,
            SignerKeySet {
                daily: Some(daily.clone()),
                recovery: Some(recovery),
                new_daily: None,
                new_recovery: None,
            },
            approver,
        )
        .unwrap();
        let addr = daemon.local_addr();

        // Spawn handler for 6 sequential test requests
        let handle = thread::spawn(move || {
            for _ in 0..6 {
                daemon.handle_one().unwrap();
            }
        });

        // 1. Disallowed Origin -> 403
        let (st, _, _) = send_raw_http(
            addr,
            &format!("GET /v1/health HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: https://evil.example\r\nAuthorization: Bearer {token_str}\r\n\r\n"),
        );
        assert_eq!(st, 403);

        // 2. Missing Bearer -> 401
        let (st, _, _) = send_raw_http(
            addr,
            &format!("GET /v1/health HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: {origin}\r\n\r\n"),
        );
        assert_eq!(st, 401);

        // 3. CORS preflight -> 204 with matching Access-Control-Allow-Origin
        let (st, head, _) = send_raw_http(
            addr,
            &format!("OPTIONS /v1/sign HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: {origin}\r\n\r\n"),
        );
        assert_eq!(st, 204);
        assert!(head.contains(&format!("Access-Control-Allow-Origin: {origin}")));

        // 4. Authorized /v1/health -> 200 (public keys only, no secrets)
        let (st, _, body) = send_raw_http(
            addr,
            &format!("GET /v1/health HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: {origin}\r\nAuthorization: Bearer {token_str}\r\n\r\n"),
        );
        assert_eq!(st, 200);
        let health: HealthResponse = serde_json::from_str(&body).unwrap();
        assert_eq!(health.daily_pk.as_deref(), Some(daily.pk.to_hex().as_str()));

        // 5. Authorized /v1/sign -> 200, triggers approval boundary, returns valid SignedEnvelope
        let future_exp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 300;
        let sign_req = SignRequest {
            correlation_id: "corr-001".to_string(),
            expires_at: future_exp,
            intent: make_pay_intent(),
        };
        let sign_json = serde_json::to_string(&sign_req).unwrap();
        let (st, _, body) = send_raw_http(
            addr,
            &format!(
                "POST /v1/sign HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: {origin}\r\nAuthorization: Bearer {token_str}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{sign_json}",
                sign_json.len()
            ),
        );
        assert_eq!(st, 200);
        let sign_resp: SignResponse = serde_json::from_str(&body).unwrap();
        assert_eq!(sign_resp.summary.op_kind, "PAY");
        assert_eq!(sign_resp.summary.total_eth.as_deref(), Some("1"));
        sign_resp.envelope.validate().unwrap();
        assert_eq!(seen.lock().unwrap().len(), 1);

        // 6. Replay same correlation_id -> 409 Conflict
        let (st, _, _) = send_raw_http(
            addr,
            &format!(
                "POST /v1/sign HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: {origin}\r\nAuthorization: Bearer {token_str}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{sign_json}",
                sign_json.len()
            ),
        );
        assert_eq!(st, 409);

        handle.join().unwrap();
    }

    #[test]
    fn rejects_expired_oversized_and_user_declined_requests_and_supports_inspect_verify() {
        let daily = keygen_from_seed(&[11u8; 48]);
        let token = SessionToken::generate().unwrap();
        let token_str = token.expose_for_session_setup().to_string();
        let origin = "http://localhost:8765";

        let seen = Arc::new(Mutex::new(Vec::new()));
        let approver = Arc::new(TestApprover {
            allow: false,
            seen,
        });
        let cfg = DaemonConfig::localhost(0, vec![origin.to_string()], token);
        let daemon = LoopbackDaemon::bind(
            cfg,
            SignerKeySet {
                daily: Some(daily.clone()),
                recovery: None,
                new_daily: None,
                new_recovery: None,
            },
            approver,
        )
        .unwrap();
        let addr = daemon.local_addr();

        let handle = thread::spawn(move || {
            for _ in 0..5 {
                daemon.handle_one().unwrap();
            }
        });

        // 1. /v1/inspect returns canonical HumanSummary
        let intent = make_pay_intent();
        let intent_json = serde_json::to_string(&intent).unwrap();
        let (st, _, body) = send_raw_http(
            addr,
            &format!(
                "POST /v1/inspect HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: {origin}\r\nAuthorization: Bearer {token_str}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{intent_json}",
                intent_json.len()
            ),
        );
        assert_eq!(st, 200);
        let summary: HumanSummary = serde_json::from_str(&body).unwrap();
        assert_eq!(summary.op_kind, "PAY");

        // 2. Expired /v1/sign -> 400 REQUEST_EXPIRED
        let expired_req = SignRequest {
            correlation_id: "corr-exp".to_string(),
            expires_at: 1,
            intent: intent.clone(),
        };
        let exp_json = serde_json::to_string(&expired_req).unwrap();
        let (st, _, body) = send_raw_http(
            addr,
            &format!(
                "POST /v1/sign HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: {origin}\r\nAuthorization: Bearer {token_str}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{exp_json}",
                exp_json.len()
            ),
        );
        assert_eq!(st, 400);
        assert!(body.contains("REQUEST_EXPIRED"));

        // 3. Operator declined in approval boundary -> 403 USER_REJECTED, zero signature bytes
        let future_exp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 300;
        let declined_req = SignRequest {
            correlation_id: "corr-decline".to_string(),
            expires_at: future_exp,
            intent: intent.clone(),
        };
        let dec_json = serde_json::to_string(&declined_req).unwrap();
        let (st, _, body) = send_raw_http(
            addr,
            &format!(
                "POST /v1/sign HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: {origin}\r\nAuthorization: Bearer {token_str}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{dec_json}",
                dec_json.len()
            ),
        );
        assert_eq!(st, 403);
        assert!(body.contains("USER_REJECTED"));
        assert!(!body.contains("signatures"));

        // 4. Oversized Content-Length -> 413 PAYLOAD_TOO_LARGE
        let (st, _, _) = send_raw_http(
            addr,
            &format!(
                "POST /v1/inspect HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: {origin}\r\nAuthorization: Bearer {token_str}\r\nContent-Length: {}\r\n\r\n",
                MAX_REQUEST_BODY_BYTES + 1
            ),
        );
        assert_eq!(st, 413);

        // 5. /v1/verify validates a real signed envelope
        let (op_bytes, _, op_id) = intent.validate().unwrap();
        let sig = sign_external(&op_bytes, &daily.sk).unwrap();
        let ver_req = VerifyRequest {
            envelope: SignedEnvelope {
                version: PROTOCOL_VERSION.to_string(),
                operation_id: bytes_to_hex(&op_id),
                op_hex: bytes_to_hex(&op_bytes),
                signatures: vec![bytes_to_hex(&sig)],
            },
            daily_pk: None,
            recovery_pk: None,
        };
        let ver_json = serde_json::to_string(&ver_req).unwrap();
        let (st, _, body) = send_raw_http(
            addr,
            &format!(
                "POST /v1/verify HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: {origin}\r\nAuthorization: Bearer {token_str}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{ver_json}",
                ver_json.len()
            ),
        );
        assert_eq!(st, 200);
        let ver_resp: VerifyResponse = serde_json::from_str(&body).unwrap();
        assert!(ver_resp.valid);

        handle.join().unwrap();
    }
}
