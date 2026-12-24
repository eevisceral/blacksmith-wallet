//! Built-in Beacon Node REST API finalized-checkpoint fetcher (`GET /eth/v2/beacon/blocks/finalized`).
//!
//! Zero external HTTP crate dependencies (uses bounded `std::net::TcpStream` HTTP/1.1).
//! Fails closed on any network, timeout, HTTP status, JSON, or execution_payload schema error.

use std::fmt;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

use crate::ConsensusCheckpoint;

const BEACON_TIMEOUT: Duration = Duration::from_secs(8);
const MAX_RESPONSE_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EvidenceError {
    InvalidUrl(String),
    Network(String),
    HttpStatus(u16),
    InvalidJson(String),
    MalformedCheckpoint(String),
}

impl fmt::Display for EvidenceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidUrl(msg) => write!(f, "invalid Beacon URL: {msg}"),
            Self::Network(msg) => write!(f, "Beacon API network error: {msg}"),
            Self::HttpStatus(code) => write!(f, "Beacon API returned HTTP {code}"),
            Self::InvalidJson(msg) => write!(f, "Beacon API returned invalid JSON: {msg}"),
            Self::MalformedCheckpoint(msg) => write!(f, "malformed Beacon checkpoint: {msg}"),
        }
    }
}

impl std::error::Error for EvidenceError {}

fn is_hex_bytes32(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) else {
        return false;
    };
    rest.len() == 64 && rest.bytes().all(|b| b.is_ascii_hexdigit())
}

fn parse_block_number(v: &serde_json::Value) -> Result<u64, EvidenceError> {
    match v {
        serde_json::Value::String(s) => {
            if let Some(hex_str) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
                u64::from_str_radix(hex_str, 16)
                    .map_err(|_| EvidenceError::MalformedCheckpoint("invalid hex block_number".into()))
            } else {
                s.parse::<u64>()
                    .map_err(|_| EvidenceError::MalformedCheckpoint("invalid decimal block_number".into()))
            }
        }
        serde_json::Value::Number(n) => n
            .as_u64()
            .ok_or_else(|| EvidenceError::MalformedCheckpoint("block_number must be non-negative u64".into())),
        _ => Err(EvidenceError::MalformedCheckpoint(
            "execution_payload.block_number missing or invalid".into(),
        )),
    }
}

/// Parse a Beacon API `/eth/v2/beacon/blocks/finalized` JSON response into a `ConsensusCheckpoint`.
pub fn parse_beacon_finalized_response(body: &[u8]) -> Result<ConsensusCheckpoint, EvidenceError> {
    let root: serde_json::Value =
        serde_json::from_slice(body).map_err(|e| EvidenceError::InvalidJson(e.to_string()))?;
    let payload = root
        .get("data")
        .and_then(|d| d.get("message"))
        .and_then(|m| m.get("body"))
        .and_then(|b| b.get("execution_payload"))
        .ok_or_else(|| {
            EvidenceError::MalformedCheckpoint(
                "missing data.message.body.execution_payload".into(),
            )
        })?;

    let block_number = parse_block_number(
        payload
            .get("block_number")
            .ok_or_else(|| EvidenceError::MalformedCheckpoint("missing block_number".into()))?,
    )?;

    let block_hash_raw = payload
        .get("block_hash")
        .and_then(|v| v.as_str())
        .ok_or_else(|| EvidenceError::MalformedCheckpoint("missing block_hash".into()))?;
    if !is_hex_bytes32(block_hash_raw) {
        return Err(EvidenceError::MalformedCheckpoint(
            "block_hash must be 32-byte 0x hex".into(),
        ));
    }

    let state_root_raw = payload
        .get("state_root")
        .and_then(|v| v.as_str())
        .ok_or_else(|| EvidenceError::MalformedCheckpoint("missing state_root".into()))?;
    if !is_hex_bytes32(state_root_raw) {
        return Err(EvidenceError::MalformedCheckpoint(
            "state_root must be 32-byte 0x hex".into(),
        ));
    }

    Ok(ConsensusCheckpoint {
        block_number,
        block_hash: Some(block_hash_raw.to_ascii_lowercase()),
        state_root: Some(state_root_raw.to_ascii_lowercase()),
    })
}

fn parse_http_url(raw: &str) -> Result<(String, u16, String), EvidenceError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(EvidenceError::InvalidUrl("URL is empty".into()));
    }
    if trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(EvidenceError::InvalidUrl(
            "URL contains whitespace or control characters".into(),
        ));
    }
    let rest = trimmed.strip_prefix("http://").ok_or_else(|| {
        EvidenceError::InvalidUrl(
            "URL must use http:// (use a local Beacon/Helios endpoint or HTTP proxy)".into(),
        )
    })?;

    let (authority, base_path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].trim_end_matches('/')),
        None => (rest, ""),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err(EvidenceError::InvalidUrl("invalid host authority".into()));
    }

    let (host, port) = if let Some(after_bracket) = authority.strip_prefix('[') {
        let end = after_bracket
            .find(']')
            .ok_or_else(|| EvidenceError::InvalidUrl("unclosed IPv6 host".into()))?;
        let host = &after_bracket[..end];
        let rem = &after_bracket[end + 1..];
        let port = if let Some(p_str) = rem.strip_prefix(':') {
            p_str
                .parse::<u16>()
                .map_err(|_| EvidenceError::InvalidUrl("invalid port".into()))?
        } else if rem.is_empty() {
            80
        } else {
            return Err(EvidenceError::InvalidUrl("invalid IPv6 authority".into()));
        };
        (host.to_string(), port)
    } else if let Some((h, p_str)) = authority.rsplit_once(':') {
        let port = p_str
            .parse::<u16>()
            .map_err(|_| EvidenceError::InvalidUrl("invalid port".into()))?;
        (h.to_string(), port)
    } else {
        (authority.to_string(), 80)
    };

    if host.is_empty() {
        return Err(EvidenceError::InvalidUrl("empty host".into()));
    }
    Ok((host, port, base_path.to_string()))
}

fn decode_chunked_body(raw: &[u8]) -> Result<Vec<u8>, EvidenceError> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < raw.len() {
        let Some(rel_end) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
            return Err(EvidenceError::Network("truncated chunked response".into()));
        };
        let size_line = std::str::from_utf8(&raw[pos..pos + rel_end])
            .map_err(|_| EvidenceError::Network("non-UTF8 chunk size".into()))?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(size_hex, 16)
            .map_err(|_| EvidenceError::Network("invalid chunk size".into()))?;
        pos += rel_end + 2;
        if chunk_len == 0 {
            return Ok(out);
        }
        if pos + chunk_len + 2 > raw.len() {
            return Err(EvidenceError::Network("incomplete chunk body".into()));
        }
        out.extend_from_slice(&raw[pos..pos + chunk_len]);
        pos += chunk_len + 2;
    }
    Err(EvidenceError::Network("missing terminating chunk".into()))
}

/// Fetch the finalized execution-layer checkpoint from `<beacon_url>/eth/v2/beacon/blocks/finalized`.
pub fn fetch_finalized_checkpoint(beacon_url: &str) -> Result<ConsensusCheckpoint, EvidenceError> {
    let (host, port, base_path) = parse_http_url(beacon_url)?;
    let addrs: Vec<_> = (host.as_str(), port)
        .to_socket_addrs()
        .map_err(|e| EvidenceError::Network(format!("DNS/address resolution failed: {e}")))?
        .collect();
    if addrs.is_empty() {
        return Err(EvidenceError::Network("no resolved addresses for Beacon host".into()));
    }

    let mut last_err = None;
    let mut stream_opt = None;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, BEACON_TIMEOUT) {
            Ok(s) => {
                stream_opt = Some(s);
                break;
            }
            Err(e) => last_err = Some(e),
        }
    }
    let mut stream = stream_opt.ok_or_else(|| {
        EvidenceError::Network(format!(
            "connect failed: {}",
            last_err
                .map(|e| e.to_string())
                .unwrap_or_else(|| "unknown".into())
        ))
    })?;

    let _ = stream.set_read_timeout(Some(BEACON_TIMEOUT));
    let _ = stream.set_write_timeout(Some(BEACON_TIMEOUT));

    let path = format!("{base_path}/eth/v2/beacon/blocks/finalized");
    let host_header = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host_header}\r\nAccept: application/json\r\nConnection: close\r\n\r\n"
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| EvidenceError::Network(format!("write failed: {e}")))?;
    stream
        .flush()
        .map_err(|e| EvidenceError::Network(format!("flush failed: {e}")))?;

    let mut buf = Vec::new();
    let mut limited = stream.take((MAX_RESPONSE_BYTES + 1) as u64);
    limited
        .read_to_end(&mut buf)
        .map_err(|e| EvidenceError::Network(format!("read failed: {e}")))?;
    if buf.len() > MAX_RESPONSE_BYTES {
        return Err(EvidenceError::Network("Beacon response exceeded 2 MiB limit".into()));
    }

    let Some(header_end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Err(EvidenceError::Network("malformed HTTP response headers".into()));
    };
    let head = std::str::from_utf8(&buf[..header_end])
        .map_err(|_| EvidenceError::Network("non-UTF8 HTTP headers".into()))?;
    let mut lines = head.lines();
    let status_line = lines
        .next()
        .ok_or_else(|| EvidenceError::Network("empty HTTP status line".into()))?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| EvidenceError::Network("invalid HTTP status code".into()))?;

    if status != 200 {
        return Err(EvidenceError::HttpStatus(status));
    }

    let mut is_chunked = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            }
        }
    }

    let raw_body = &buf[header_end + 4..];
    let body = if is_chunked {
        decode_chunked_body(raw_body)?
    } else {
        raw_body.to_vec()
    };

    parse_beacon_finalized_response(&body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{BlockHeaderRef, ChainEvidenceEvaluator, ChainProfile, NetworkState, RpcObservation, VaultStateView};
    use pq_core::constants::{ETHEREUM_L1_CHAIN_ID, ETHEREUM_L1_GENESIS_HASH};
    use std::net::TcpListener;
    use std::thread;

    const CODE_HASH: &str = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const VAULT: &str = "0x1111111111111111111111111111111111111111";
    const FIN_HASH: &str = "0x2222222222222222222222222222222222222222222222222222222222222222";
    const STATE_ROOT: &str = "0x5555555555555555555555555555555555555555555555555555555555555555";
    const WRONG_HASH: &str = "0x3333333333333333333333333333333333333333333333333333333333333333";

    fn spawn_mock_beacon(responses: Vec<(u16, String)>) -> (String, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            for (status, body) in responses {
                let (mut stream, _) = listener.accept().unwrap();
                let mut req_buf = [0u8; 1024];
                let n = stream.read(&mut req_buf).unwrap();
                let req = String::from_utf8_lossy(&req_buf[..n]);
                assert!(req.starts_with("GET /eth/v2/beacon/blocks/finalized HTTP/1.1"));
                let resp = format!(
                    "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(resp.as_bytes()).unwrap();
                stream.flush().unwrap();
            }
        });
        (format!("http://{addr}"), handle)
    }

    fn make_obs(id: &str, now: u64, fin_hash: &str) -> RpcObservation {
        RpcObservation {
            endpoint_id: id.to_string(),
            chain_id: ETHEREUM_L1_CHAIN_ID,
            genesis_hash: ETHEREUM_L1_GENESIS_HASH.to_string(),
            finalized: BlockHeaderRef {
                number: 100,
                hash: fin_hash.to_string(),
                timestamp: now - 768,
                state_root: Some(STATE_ROOT.to_string()),
            },
            latest: BlockHeaderRef {
                number: 164,
                hash: "0x1111111111111111111111111111111111111111111111111111111111111111".into(),
                timestamp: now - 10,
                state_root: None,
            },
            vault_state: VaultStateView {
                vault: VAULT.to_string(),
                code_hash: CODE_HASH.to_string(),
                balance_wei: "1000000000000000000".to_string(),
                epoch: 0,
                ordinary_seq: 1,
                control_seq: 0,
                recovery_seq: 0,
                pending_recovery: None,
            },
            factory_code_hash: None,
            verifier_code_hash: None,
            checkpoint_block: None,
        }
    }

    #[test]
    fn beacon_fetcher_verifies_valid_disputes_mismatch_and_fails_closed() {
        let valid_body = serde_json::json!({
            "data": {
                "message": {
                    "body": {
                        "execution_payload": {
                            "block_number": "100",
                            "block_hash": FIN_HASH.to_ascii_uppercase(),
                            "state_root": STATE_ROOT,
                        }
                    }
                }
            }
        })
        .to_string();

        let malformed_body = serde_json::json!({
            "data": { "message": { "body": { "execution_payload": { "block_number": "100" } } } }
        })
        .to_string();

        let (url, handle) = spawn_mock_beacon(vec![
            (200, valid_body),
            (200, malformed_body),
            (503, "unavailable".to_string()),
        ]);

        // 1. Valid finalized checkpoint -> Verified with checkpoint_verified = true
        let cp = fetch_finalized_checkpoint(&url).unwrap();
        assert_eq!(cp.block_number, 100);
        assert_eq!(cp.block_hash.as_deref(), Some(FIN_HASH));
        assert_eq!(cp.state_root.as_deref(), Some(STATE_ROOT));

        let now = 1_800_000_200;
        let mut profile = ChainProfile::ethereum_l1(CODE_HASH);
        profile.consensus_checkpoint = Some(cp.clone());
        let mut eval = ChainEvidenceEvaluator::new(profile);
        let o1 = make_obs("rpc-a", now, FIN_HASH);
        let o2 = make_obs("rpc-b", now, FIN_HASH);
        let rep = eval.evaluate(&[o1, o2], &[], now);
        assert_eq!(rep.state, NetworkState::Verified);
        assert!(rep.checkpoint_verified);

        // 2. Mismatched blockHash -> Disputed
        let bad1 = make_obs("rpc-a", now, WRONG_HASH);
        let bad2 = make_obs("rpc-b", now, WRONG_HASH);
        let disputed = eval.evaluate(&[bad1, bad2], &[], now + 12);
        assert_eq!(disputed.state, NetworkState::Disputed);
        assert!(!disputed.checkpoint_verified);

        // 3. Malformed payload -> fail closed
        assert!(matches!(
            fetch_finalized_checkpoint(&url),
            Err(EvidenceError::MalformedCheckpoint(_))
        ));

        // 4. HTTP 503 -> fail closed
        assert!(matches!(
            fetch_finalized_checkpoint(&url),
            Err(EvidenceError::HttpStatus(503))
        ));

        handle.join().unwrap();

        // 5. Unreachable Beacon server -> fail closed
        assert!(matches!(
            fetch_finalized_checkpoint(&url),
            Err(EvidenceError::Network(_))
        ));

        // 6. Invalid URL scheme -> fail closed
        assert!(matches!(
            fetch_finalized_checkpoint("ftp://127.0.0.1:5052"),
            Err(EvidenceError::InvalidUrl(_))
        ));
    }
}
