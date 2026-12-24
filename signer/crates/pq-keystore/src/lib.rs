//! Encrypted on-disk keystore for independent daily and offline recovery SLH-DSA-SHA2-128s keys.
//!
//! Security properties (W06):
//! - Independent OS CSPRNG (`getrandom`) 48-byte seeds for Daily and Recovery keys (never derived from EOA or shared).
//! - Argon2id (RFC 9106) KDF + XChaCha20-Poly1305 AEAD encryption with unique random 16B salt and 24B nonce.
//! - Atomic write-temp-rename with strict Unix `0600` permissions; refuses to load world/group-readable keystores or pass files.
//! - Secret key material and passphrases are zeroized on drop and redacted from Debug/error output.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use pq_core::codec::{bytes_to_hex, compute_key_fingerprint, hex_to_bytes, hex_to_fixed, KeyRole};
use pq_core::constants::{PK_LEN, PROTOCOL_VERSION, SEED_LEN, SK_LEN};
use pq_core::slh_dsa::{keygen_from_seed, Keypair, PublicKey, SecretKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const KEYSTORE_FORMAT_VERSION: u32 = 1;
/// Hard protocol invariant: `BKVLT001:DERIVE:*` and `bkv1-`/`bkv1m-` seeds are strictly bound to
/// standard unpruned FIPS 205 `SLH-DSA-SHA2-128s`. Never reuse these seeds across any pruned
/// hypertree or non-standard parameter variant (sharing a seed across differing tree/pruning
/// builds causes WOTS+ one-time key reuse and collapses security).
pub const SEED_DERIVATION_SCHEME: &str = "FIPS-205-SLH-DSA-SHA2-128s";
pub const MASTER_DERIVATION_DOMAIN_PREFIX: &str = "BKVLT001:DERIVE:";
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 24;
const KEY_LEN: usize = 32;

/// Argon2id KDF parameters. Production defaults follow OWASP/RFC 9106 (64 MiB, t=3, p=1).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct KdfParams {
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl Default for KdfParams {
    fn default() -> Self {
        Self {
            m_cost_kib: 65_536, // 64 MiB
            t_cost: 3,
            p_cost: 1,
        }
    }
}

impl KdfParams {
    /// Lightweight parameters for unit tests only (fast execution).
    pub fn fast_for_test() -> Self {
        Self {
            m_cost_kib: 1_024,
            t_cost: 1,
            p_cost: 1,
        }
    }

    fn validate(&self) -> Result<(), KeystoreError> {
        if self.m_cost_kib < 1_024 || self.m_cost_kib > 1_048_576 {
            return Err(KeystoreError::InvalidKdfParams(
                "m_cost_kib outside safe bounds [1024, 1048576]".into(),
            ));
        }
        if self.t_cost < 1 || self.t_cost > 32 {
            return Err(KeystoreError::InvalidKdfParams(
                "t_cost outside safe bounds [1, 32]".into(),
            ));
        }
        if self.p_cost < 1 || self.p_cost > 16 {
            return Err(KeystoreError::InvalidKdfParams(
                "p_cost outside safe bounds [1, 16]".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug)]
pub enum KeystoreError {
    EntropyFailure(String),
    InvalidKdfParams(String),
    CryptoError(String),
    DecryptionFailed,
    PublicKeyMismatch,
    DuplicateVaultKeys,
    InsecurePermissions(String),
    Io(String),
    InvalidFormat(String),
}

impl std::fmt::Display for KeystoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EntropyFailure(m) => write!(f, "OS entropy failure: {m}"),
            Self::InvalidKdfParams(m) => write!(f, "invalid KDF params: {m}"),
            Self::CryptoError(m) => write!(f, "keystore crypto error: {m}"),
            Self::DecryptionFailed => {
                f.write_str("keystore decryption failed (wrong passphrase or corrupted file)")
            }
            Self::PublicKeyMismatch => {
                f.write_str("decrypted secret key does not match keystore public key")
            }
            Self::DuplicateVaultKeys => {
                f.write_str("daily and recovery keys must be distinct and non-zero")
            }
            Self::InsecurePermissions(m) => write!(f, "insecure file permissions: {m}"),
            Self::Io(m) => write!(f, "keystore I/O error: {m}"),
            Self::InvalidFormat(m) => write!(f, "invalid keystore format: {m}"),
        }
    }
}

impl std::error::Error for KeystoreError {}

/// Zeroizing passphrase wrapper (redacted in Debug).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Passphrase(String);

impl std::fmt::Debug for Passphrase {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Passphrase([REDACTED])")
    }
}

impl Passphrase {
    pub fn new(s: impl Into<String>) -> Result<Self, KeystoreError> {
        let v = s.into();
        if v.is_empty() {
            return Err(KeystoreError::InvalidFormat(
                "passphrase must not be empty".into(),
            ));
        }
        Ok(Self(v))
    }

    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KeystoreCrypto {
    pub kdf: String,
    pub kdf_params: KdfParams,
    pub salt_hex: String,
    pub cipher: String,
    pub nonce_hex: String,
    pub ciphertext_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EncryptedKeystore {
    pub format_version: u32,
    pub protocol: String,
    pub scheme: String,
    pub role: KeyRole,
    pub public_key: String,
    pub fingerprint: String,
    pub crypto: KeystoreCrypto,
}

#[derive(Debug, Clone)]
pub struct VaultKeyBundle {
    pub daily: Keypair,
    pub recovery: Keypair,
}

fn fill_random(buf: &mut [u8]) -> Result<(), KeystoreError> {
    getrandom::getrandom(buf).map_err(|e| KeystoreError::EntropyFailure(e.to_string()))
}

/// Zeroizing wrapper for a deterministic paper-backupable recovery string (redacted in Debug).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct PaperSeedBackup(String);

impl std::fmt::Debug for PaperSeedBackup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PaperSeedBackup([REDACTED])")
    }
}

impl PaperSeedBackup {
    pub fn expose_for_paper_backup(&self) -> &str {
        &self.0
    }
}

fn format_grouped_hex(prefix: &str, bytes: &[u8]) -> String {
    let hex_str = hex::encode(bytes);
    let mut out = String::with_capacity(prefix.len() + 1 + hex_str.len() + hex_str.len() / 4);
    out.push_str(prefix);
    for (i, chunk) in hex_str.as_bytes().chunks(4).enumerate() {
        out.push('-');
        let _ = i;
        out.push_str(std::str::from_utf8(chunk).expect("ascii hex"));
    }
    out
}

fn parse_grouped_hex(input: &str, expected_prefix: &str, expected_len: usize) -> Result<Vec<u8>, KeystoreError> {
    let trimmed = zeroize::Zeroizing::new(input.trim().to_ascii_lowercase());
    let body = trimmed
        .strip_prefix(expected_prefix)
        .unwrap_or(&trimmed);
    let cleaned = zeroize::Zeroizing::new(body
        .chars()
        .filter(|c| !c.is_ascii_whitespace() && *c != '-' && *c != '_')
        .collect::<String>());
    if cleaned.len() != expected_len * 2 {
        return Err(KeystoreError::InvalidFormat(format!(
            "backup string must decode to {expected_len} bytes ({} hex chars), got {} chars",
            expected_len * 2,
            cleaned.len()
        )));
    }
    hex::decode(cleaned.as_str()).map_err(|e| KeystoreError::InvalidFormat(format!("invalid hex in backup: {e}")))
}

fn checksum2(domain: &[u8], payload: &[u8]) -> [u8; 2] {
    let mut h = Sha256::new();
    h.update(domain);
    h.update(payload);
    let d = h.finalize();
    [d[0], d[1]]
}

/// Export a deterministic, checksummed paper backup string for any SLH-DSA-SHA2-128s keypair.
/// Format: `bkv1-<25 groups of 4 hex chars>` encoding the 48-byte seed + 2-byte SHA-256 checksum.
pub fn export_seed_backup(keypair: &Keypair) -> PaperSeedBackup {
    let mut buf = [0u8; SEED_LEN + 2];
    buf[..SEED_LEN].copy_from_slice(&keypair.sk.as_bytes()[..SEED_LEN]);
    let csum = checksum2(b"BKVLT001:SEED", &buf[..SEED_LEN]);
    buf[SEED_LEN..].copy_from_slice(&csum);
    let formatted = format_grouped_hex("bkv1", &buf);
    buf.zeroize();
    PaperSeedBackup(formatted)
}

/// Restore the exact SLH-DSA-SHA2-128s keypair from a `bkv1-...` paper backup string.
/// Rejects any single-character typo via the 16-bit SHA-256 checksum.
pub fn restore_keypair_from_seed_backup(backup: &str) -> Result<Keypair, KeystoreError> {
    let mut raw = parse_grouped_hex(backup, "bkv1", SEED_LEN + 2)?;
    let expected = checksum2(b"BKVLT001:SEED", &raw[..SEED_LEN]);
    if raw[SEED_LEN..] != expected {
        raw.zeroize();
        return Err(KeystoreError::InvalidFormat(
            "paper seed backup checksum mismatch (check for typos)".into(),
        ));
    }
    let mut seed = [0u8; SEED_LEN];
    seed.copy_from_slice(&raw[..SEED_LEN]);
    raw.zeroize();
    let kp = keygen_from_seed(&seed);
    seed.zeroize();
    Ok(kp)
}

/// Generate a 256-bit checksummed master vault backup phrase (`bkv1m-...`) that deterministically
/// derives independent Daily and Recovery SLH-DSA-SHA2-128s keys.
pub fn generate_master_recovery_phrase() -> Result<PaperSeedBackup, KeystoreError> {
    let mut buf = [0u8; 34];
    fill_random(&mut buf[..32])?;
    let csum = checksum2(b"BKVLT001:MASTER", &buf[..32]);
    buf[32..].copy_from_slice(&csum);
    let formatted = format_grouped_hex("bkv1m", &buf);
    buf.zeroize();
    Ok(PaperSeedBackup(formatted))
}

fn expand_master_seed(master32: &[u8; 32], role_tag: &[u8]) -> [u8; SEED_LEN] {
    // Domain-separated strictly for standard FIPS 205 SLH-DSA-SHA2-128s (`SEED_DERIVATION_SCHEME`).
    // Any future non-standard or pruned parameter variant MUST use a distinct domain prefix that
    // hashes its full parameter/pruning descriptor.
    let mut out = [0u8; SEED_LEN];
    for block in 0u8..2u8 {
        let mut h = Sha256::new();
        h.update(MASTER_DERIVATION_DOMAIN_PREFIX.as_bytes());
        h.update(role_tag);
        h.update([block]);
        h.update(master32);
        let d = h.finalize();
        if block == 0 {
            out[0..32].copy_from_slice(&d);
        } else {
            out[32..48].copy_from_slice(&d[0..16]);
        }
    }
    out
}

/// Deterministically derive an independent Daily + Recovery vault key bundle from a `bkv1m-...`
/// master recovery phrase.
pub fn derive_vault_bundle_from_master_phrase(phrase: &str) -> Result<VaultKeyBundle, KeystoreError> {
    let mut raw = parse_grouped_hex(phrase, "bkv1m", 34)?;
    let expected = checksum2(b"BKVLT001:MASTER", &raw[..32]);
    if raw[32..] != expected {
        raw.zeroize();
        return Err(KeystoreError::InvalidFormat(
            "master recovery phrase checksum mismatch (check for typos)".into(),
        ));
    }
    let mut master = [0u8; 32];
    master.copy_from_slice(&raw[..32]);
    raw.zeroize();

    let mut daily_seed = expand_master_seed(&master, b"DAILY");
    let mut recovery_seed = expand_master_seed(&master, b"RECOVERY");
    master.zeroize();

    let daily = keygen_from_seed(&daily_seed);
    let recovery = keygen_from_seed(&recovery_seed);
    daily_seed.zeroize();
    recovery_seed.zeroize();

    if daily.pk == recovery.pk {
        return Err(KeystoreError::DuplicateVaultKeys);
    }
    Ok(VaultKeyBundle { daily, recovery })
}

/// Generate a single SLH-DSA-SHA2-128s keypair from OS CSPRNG.
pub fn generate_keypair() -> Result<Keypair, KeystoreError> {
    let mut seed = [0u8; SEED_LEN];
    fill_random(&mut seed)?;
    let kp = keygen_from_seed(&seed);
    seed.zeroize();
    Ok(kp)
}

/// Generate independent high-entropy Daily and Offline Recovery keypairs for a vault.
pub fn generate_vault_key_bundle() -> Result<VaultKeyBundle, KeystoreError> {
    let daily = generate_keypair()?;
    let recovery = generate_keypair()?;
    if daily.pk == recovery.pk
        || daily.pk.as_bytes().iter().all(|&b| b == 0)
        || recovery.pk.as_bytes().iter().all(|&b| b == 0)
    {
        return Err(KeystoreError::DuplicateVaultKeys);
    }
    Ok(VaultKeyBundle { daily, recovery })
}

fn derive_aead_key(
    passphrase: &Passphrase,
    salt: &[u8; SALT_LEN],
    params: KdfParams,
) -> Result<[u8; KEY_LEN], KeystoreError> {
    params.validate()?;
    let argon_params = Params::new(params.m_cost_kib, params.t_cost, params.p_cost, Some(KEY_LEN))
        .map_err(|e| KeystoreError::InvalidKdfParams(e.to_string()))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);
    let mut key = [0u8; KEY_LEN];
    argon2
        .hash_password_into(passphrase.as_bytes(), salt, &mut key)
        .map_err(|e| KeystoreError::CryptoError(e.to_string()))?;
    Ok(key)
}

fn build_aad(role: KeyRole, pk: &PublicKey) -> Vec<u8> {
    let mut aad = Vec::with_capacity(PROTOCOL_VERSION.len() + 1 + PK_LEN);
    aad.extend_from_slice(PROTOCOL_VERSION.as_bytes());
    aad.push(role as u8);
    aad.extend_from_slice(pk.as_bytes());
    aad
}

/// Encrypt a keypair into an authenticated on-disk keystore structure.
pub fn encrypt_keystore(
    keypair: &Keypair,
    role: KeyRole,
    passphrase: &Passphrase,
    kdf_params: KdfParams,
) -> Result<EncryptedKeystore, KeystoreError> {
    let mut salt = [0u8; SALT_LEN];
    let mut nonce_bytes = [0u8; NONCE_LEN];
    fill_random(&mut salt)?;
    fill_random(&mut nonce_bytes)?;

    let mut key = derive_aead_key(passphrase, &salt, kdf_params)?;
    let cipher = XChaCha20Poly1305::new_from_slice(&key)
        .map_err(|e| KeystoreError::CryptoError(e.to_string()))?;
    key.zeroize();

    let aad = build_aad(role, &keypair.pk);
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(&nonce_bytes),
            Payload {
                msg: keypair.sk.as_bytes(),
                aad: &aad,
            },
        )
        .map_err(|e| KeystoreError::CryptoError(e.to_string()))?;

    let fp = compute_key_fingerprint(keypair.pk.as_bytes());
    Ok(EncryptedKeystore {
        format_version: KEYSTORE_FORMAT_VERSION,
        protocol: PROTOCOL_VERSION.to_string(),
        scheme: SEED_DERIVATION_SCHEME.to_string(),
        role,
        public_key: keypair.pk.to_hex(),
        fingerprint: bytes_to_hex(&fp),
        crypto: KeystoreCrypto {
            kdf: "argon2id".to_string(),
            kdf_params,
            salt_hex: bytes_to_hex(&salt),
            cipher: "xchacha20-poly1305".to_string(),
            nonce_hex: bytes_to_hex(&nonce_bytes),
            ciphertext_hex: bytes_to_hex(&ciphertext),
        },
    })
}

/// Decrypt an `EncryptedKeystore` and verify its embedded public key & fingerprint.
pub fn decrypt_keystore(
    ks: &EncryptedKeystore,
    passphrase: &Passphrase,
) -> Result<Keypair, KeystoreError> {
    if ks.format_version != KEYSTORE_FORMAT_VERSION {
        return Err(KeystoreError::InvalidFormat(format!(
            "unsupported keystore format_version {}",
            ks.format_version
        )));
    }
    if ks.protocol != PROTOCOL_VERSION {
        return Err(KeystoreError::InvalidFormat(format!(
            "unsupported keystore protocol {}",
            ks.protocol
        )));
    }
    if ks.scheme != SEED_DERIVATION_SCHEME {
        return Err(KeystoreError::InvalidFormat(format!(
            "unsupported keystore scheme '{}' (strict seed domain isolation requires '{}')",
            ks.scheme, SEED_DERIVATION_SCHEME
        )));
    }
    if ks.crypto.kdf != "argon2id" || ks.crypto.cipher != "xchacha20-poly1305" {
        return Err(KeystoreError::InvalidFormat(
            "unsupported kdf or cipher".into(),
        ));
    }

    let expected_pk = PublicKey(
        hex_to_fixed::<PK_LEN>(&ks.public_key)
            .map_err(|e| KeystoreError::InvalidFormat(e.to_string()))?,
    );
    let salt = hex_to_fixed::<SALT_LEN>(&ks.crypto.salt_hex)
        .map_err(|e| KeystoreError::InvalidFormat(e.to_string()))?;
    let nonce_bytes = hex_to_fixed::<NONCE_LEN>(&ks.crypto.nonce_hex)
        .map_err(|e| KeystoreError::InvalidFormat(e.to_string()))?;
    let ciphertext = hex_to_bytes(&ks.crypto.ciphertext_hex, None)
        .map_err(|e| KeystoreError::InvalidFormat(e.to_string()))?;

    let mut key = derive_aead_key(passphrase, &salt, ks.crypto.kdf_params)?;
    let cipher = XChaCha20Poly1305::new_from_slice(&key)
        .map_err(|e| KeystoreError::CryptoError(e.to_string()))?;
    key.zeroize();

    let aad = build_aad(ks.role, &expected_pk);
    let mut plaintext = cipher
        .decrypt(
            XNonce::from_slice(&nonce_bytes),
            Payload {
                msg: &ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| KeystoreError::DecryptionFailed)?;

    if plaintext.len() != SK_LEN {
        plaintext.zeroize();
        return Err(KeystoreError::InvalidFormat(
            "decrypted secret key length mismatch".into(),
        ));
    }

    let mut sk_arr = [0u8; SK_LEN];
    sk_arr.copy_from_slice(&plaintext);
    plaintext.zeroize();

    let sk = SecretKey::from_bytes(sk_arr);
    sk_arr.zeroize();

    let derived_pk = sk.public_key();
    if derived_pk != expected_pk {
        return Err(KeystoreError::PublicKeyMismatch);
    }

    Ok(Keypair {
        pk: derived_pk,
        sk,
    })
}

/// Enforce Unix `0600` permissions on a secret file before reading it.
/// On non-Unix platforms (e.g. Windows), verifies the path exists and is a regular file.
pub fn assert_strict_permissions(path: &Path) -> Result<(), KeystoreError> {
    let meta = fs::metadata(path).map_err(|e| KeystoreError::Io(e.to_string()))?;
    if !meta.is_file() {
        return Err(KeystoreError::InsecurePermissions(format!(
            "{} is not a regular file",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(KeystoreError::InsecurePermissions(format!(
                "{} has mode {:04o}; expected 0600 (no group/other access)",
                path.display(),
                mode
            )));
        }
    }
    Ok(())
}

/// Atomically write an encrypted keystore to disk with strict `0600` permissions.
pub fn write_keystore_file(path: &Path, ks: &EncryptedKeystore) -> Result<(), KeystoreError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| KeystoreError::Io(e.to_string()))?;
        }
    }
    let json = serde_json::to_vec_pretty(ks)
        .map_err(|e| KeystoreError::InvalidFormat(e.to_string()))?;

    let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let io_err = |e: std::io::Error| KeystoreError::Io(e.to_string());
    #[cfg(unix)]
    let dir = {
        use std::os::unix::fs::MetadataExt;
        let dir = fs::File::open(parent).map_err(io_err)?;
        let metadata = dir.metadata().map_err(io_err)?;
        // SAFETY: geteuid has no arguments or preconditions.
        let owner = unsafe { libc::geteuid() };
        if !metadata.is_dir() || (metadata.uid() != owner && metadata.uid() != 0) {
            return Err(KeystoreError::InsecurePermissions("untrusted output owner".into()));
        }
        let mode = metadata.mode();
        if mode & 0o022 != 0 && mode & 0o1000 == 0 {
            return Err(KeystoreError::InsecurePermissions("untrusted output directory".into()));
        }
        dir
    };
    let mut nonce = [0u8; 16];
    fill_random(&mut nonce)?;
    let tmp_path = parent.join(format!(".keystore-{}.tmp", hex::encode(nonce)));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = opts.open(&tmp_path).map_err(io_err)?;
    let result = (|| -> std::io::Result<()> {
        let meta = file.metadata()?;
        if !meta.is_file() { return Err(std::io::ErrorKind::InvalidData.into()); }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if meta.mode() & 0o777 != 0o600 || meta.nlink() != 1 {
                return Err(std::io::ErrorKind::PermissionDenied.into());
            }
        }
        file.write_all(&json)?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp_path, path)
    })();
    if let Err(e) = result {
        let _ = fs::remove_file(&tmp_path);
        return Err(io_err(e));
    }
    #[cfg(unix)]
    dir.sync_all().map_err(io_err)?;
    Ok(())
}

/// Read an encrypted keystore file after verifying strict `0600` permissions.
pub fn read_keystore_file(path: &Path) -> Result<EncryptedKeystore, KeystoreError> {
    assert_strict_permissions(path)?;
    let bytes = fs::read(path).map_err(|e| KeystoreError::Io(e.to_string()))?;
    serde_json::from_slice(&bytes).map_err(|e| KeystoreError::InvalidFormat(e.to_string()))
}

/// Read a passphrase from a `0600` file (trims trailing newline only).
pub fn read_passphrase_file(path: &Path) -> Result<Passphrase, KeystoreError> {
    assert_strict_permissions(path)?;
    let mut raw = fs::read_to_string(path).map_err(|e| KeystoreError::Io(e.to_string()))?;
    let trimmed = raw.trim_end_matches(&['\r', '\n'][..]).to_string();
    raw.zeroize();
    Passphrase::new(trimmed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn tmp_file(name: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("blacksmith-pq-ks-{name}-{nanos}"));
        fs::create_dir(&dir).unwrap();
        dir.join("key.json")
    }

    #[test]
    fn generate_encrypt_write_read_decrypt_independent_vault_keys() {
        let bundle = generate_vault_key_bundle().unwrap();
        assert_ne!(bundle.daily.pk, bundle.recovery.pk);

        let daily_pass = Passphrase::new("daily-passphrase-123").unwrap();
        let rec_pass = Passphrase::new("recovery-offline-passphrase-456").unwrap();

        assert!(format!("{daily_pass:?}").contains("REDACTED"));
        assert!(!format!("{daily_pass:?}").contains("daily-passphrase"));

        let daily_ks = encrypt_keystore(
            &bundle.daily,
            KeyRole::Daily,
            &daily_pass,
            KdfParams::fast_for_test(),
        )
        .unwrap();
        let rec_ks = encrypt_keystore(
            &bundle.recovery,
            KeyRole::Recovery,
            &rec_pass,
            KdfParams::fast_for_test(),
        )
        .unwrap();

        let daily_path = tmp_file("daily");
        let rec_path = tmp_file("recovery");
        let legacy_temp = daily_path.with_extension(format!("json.tmp.{}", std::process::id()));
        fs::write(&legacy_temp, b"existing").unwrap();
        write_keystore_file(&daily_path, &daily_ks).unwrap();
        assert_eq!(fs::read(&legacy_temp).unwrap(), b"existing");
        fs::remove_file(legacy_temp).unwrap();
        write_keystore_file(&rec_path, &rec_ks).unwrap();

        let loaded_daily = read_keystore_file(&daily_path).unwrap();
        let loaded_rec = read_keystore_file(&rec_path).unwrap();

        let dec_daily = decrypt_keystore(&loaded_daily, &daily_pass).unwrap();
        let dec_rec = decrypt_keystore(&loaded_rec, &rec_pass).unwrap();
        assert_eq!(dec_daily.pk, bundle.daily.pk);
        assert_eq!(dec_rec.pk, bundle.recovery.pk);

        // Wrong passphrase fails cleanly
        let wrong = Passphrase::new("wrong-pass").unwrap();
        assert!(matches!(
            decrypt_keystore(&loaded_daily, &wrong),
            Err(KeystoreError::DecryptionFailed)
        ));

        // Role tampering fails AEAD AAD check
        let mut tampered = loaded_daily.clone();
        tampered.role = KeyRole::Recovery;
        assert!(matches!(
            decrypt_keystore(&tampered, &daily_pass),
            Err(KeystoreError::DecryptionFailed)
        ));

        let _ = fs::remove_file(&daily_path);
        fs::remove_dir(daily_path.parent().unwrap()).unwrap();
        let _ = fs::remove_file(&rec_path);
        fs::remove_dir(rec_path.parent().unwrap()).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn rejects_world_readable_keystore_and_pass_file() {
        use std::os::unix::fs::PermissionsExt;

        let kp = generate_keypair().unwrap();
        let pass = Passphrase::new("secret-pass").unwrap();
        let ks = encrypt_keystore(&kp, KeyRole::Daily, &pass, KdfParams::fast_for_test()).unwrap();
        let path = tmp_file("insecure");
        write_keystore_file(&path, &ks).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();

        assert!(matches!(
            read_keystore_file(&path),
            Err(KeystoreError::InsecurePermissions(_))
        ));
        let _ = fs::remove_file(&path);
        fs::remove_dir(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn paper_seed_backup_round_trip_and_checksum_rejection() {
        let kp = generate_keypair().unwrap();
        let backup = export_seed_backup(&kp);
        let text = backup.expose_for_paper_backup();
        assert!(text.starts_with("bkv1-"));
        assert!(format!("{backup:?}").contains("REDACTED"));

        // Exact round-trip with whitespace and uppercase variations
        let restored = restore_keypair_from_seed_backup(&text.to_ascii_uppercase().replace('-', " ")).unwrap();
        assert_eq!(restored.pk, kp.pk);
        assert_eq!(restored.sk.as_bytes(), kp.sk.as_bytes());

        // Single-character typo must fail SHA-256 checksum
        let mut chars: Vec<char> = text.chars().collect();
        let last = chars.len() - 1;
        chars[last] = if chars[last] == '0' { '1' } else { '0' };
        let bad: String = chars.into_iter().collect();
        assert!(matches!(
            restore_keypair_from_seed_backup(&bad),
            Err(KeystoreError::InvalidFormat(_))
        ));
    }

    #[test]
    fn master_recovery_phrase_deterministically_derives_distinct_vault_keys() {
        let phrase = generate_master_recovery_phrase().unwrap();
        let text = phrase.expose_for_paper_backup();
        assert!(text.starts_with("bkv1m-"));

        let b1 = derive_vault_bundle_from_master_phrase(text).unwrap();
        let b2 = derive_vault_bundle_from_master_phrase(text).unwrap();
        assert_ne!(b1.daily.pk, b1.recovery.pk);
        assert_eq!(b1.daily.pk, b2.daily.pk);
        assert_eq!(b1.recovery.pk, b2.recovery.pk);
        assert_eq!(b1.daily.sk.as_bytes(), b2.daily.sk.as_bytes());
        assert_eq!(b1.recovery.sk.as_bytes(), b2.recovery.sk.as_bytes());

        // Checksum tamper rejection
        let mut chars: Vec<char> = text.chars().collect();
        let last = chars.len() - 1;
        chars[last] = if chars[last] == 'a' { 'b' } else { 'a' };
        let bad: String = chars.into_iter().collect();
        assert!(derive_vault_bundle_from_master_phrase(&bad).is_err());
    }

    #[test]
    fn rejects_non_standard_scheme_for_seed_domain_isolation() {
        let kp = generate_keypair().unwrap();
        let pass = Passphrase::new("isolation-passphrase").unwrap();
        let mut ks = encrypt_keystore(&kp, KeyRole::Daily, &pass, KdfParams::fast_for_test()).unwrap();
        ks.scheme = "FIPS-205-SLH-DSA-SHA2-128s-pruned".to_string();
        assert!(matches!(
            decrypt_keystore(&ks, &pass),
            Err(KeystoreError::InvalidFormat(_))
        ));
    }
}
