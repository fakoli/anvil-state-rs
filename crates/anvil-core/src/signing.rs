//! Ed25519 key storage (`0600` PKCS#8 PEM + `O_NOFOLLOW` + atomic publication),
//! strict signing/verification (`verify_strict`), and fail-closed trust lists
//! for portable `AcceptanceProof` and `VerifiedProof`.

use std::collections::BTreeSet;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};

use ed25519_dalek::pkcs8::{DecodePrivateKey, EncodePrivateKey};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use pkcs8::LineEnding;
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::canonical::sha256_hex;
use crate::error::SigningError;
use crate::models::{AcceptanceProof, VerifiedProof};

/// Supported asymmetric signature algorithm name.
pub const ALGORITHM_ED25519: &str = "ed25519";

/// Default private key filename inside a keys directory.
pub const PRIVATE_KEY_FILENAME: &str = "ed25519.pem";

/// Hard upper byte cap when reading an Ed25519 PKCS#8 PEM private key file (`16 KiB`).
pub const MAX_KEY_FILE_BYTES: usize = 16 * 1024;

/// Hard upper byte cap when reading a trust list file (`1 MiB`).
pub const MAX_TRUST_LIST_BYTES: usize = 1024 * 1024;

const PUBLIC_KEY_HEX_LEN: usize = 64;
const FINGERPRINT_HEX_LEN: usize = 16;
const SIGNATURE_HEX_LEN: usize = 128;

/// Loaded Ed25519 signing keypair. Private material is zeroized on drop and redacted in `Debug`.
pub struct SignerKey {
    inner: SigningKey,
}

// `ed25519_dalek::SigningKey` implements `ZeroizeOnDrop` via the enabled `zeroize` feature.
impl ZeroizeOnDrop for SignerKey {}

impl fmt::Debug for SignerKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignerKey")
            .field("public_key", &self.public_key_hex())
            .field("signer_id", &self.signer_id())
            .finish()
    }
}

impl SignerKey {
    /// Generate a fresh Ed25519 keypair from OS cryptographic randomness.
    pub fn generate() -> Result<Self, SigningError> {
        let mut seed = Zeroizing::new([0u8; 32]);
        getrandom::fill(seed.as_mut()).map_err(|e| SigningError::RandomFailure(e.to_string()))?;
        Ok(Self {
            inner: SigningKey::from_bytes(&seed),
        })
    }

    /// Parse a PKCS#8 PEM-encoded Ed25519 private key.
    pub fn from_pkcs8_pem(pem: &str) -> Result<Self, SigningError> {
        let inner =
            SigningKey::from_pkcs8_pem(pem).map_err(|e| SigningError::Pkcs8Error(e.to_string()))?;
        Ok(Self { inner })
    }

    /// Load an existing private key from `path` enforcing strict key custody (`0600`/`0400`,
    /// `O_NOFOLLOW`, `O_NONBLOCK`, regular file, and bounded byte read) without creating one.
    pub fn load_from_path(path: &Path) -> Result<Self, SigningError> {
        match read_existing_signer(path)? {
            Some(signer) => Ok(signer),
            None => Err(SigningError::Io(std::io::Error::new(
                ErrorKind::NotFound,
                format!("private key file not found: {}", path.display()),
            ))),
        }
    }

    /// Encode this signing key as PKCS#8 PEM in a zeroizing buffer.
    pub fn to_pkcs8_pem(&self) -> Result<Zeroizing<String>, SigningError> {
        self.inner
            .to_pkcs8_pem(LineEnding::LF)
            .map_err(|e| SigningError::Pkcs8Error(e.to_string()))
    }

    /// Return the raw 32-byte Ed25519 verifying (public) key bytes.
    #[must_use]
    pub fn verifying_key_bytes(&self) -> [u8; 32] {
        self.inner.verifying_key().to_bytes()
    }

    /// Return the raw 32-byte Ed25519 public key encoded as 64 lowercase hex characters.
    #[must_use]
    pub fn public_key_hex(&self) -> String {
        hex::encode(self.verifying_key_bytes())
    }

    /// Return the stable 16-hex-character key fingerprint (`SHA-256(raw_pubkey)[..16]`).
    #[must_use]
    pub fn signer_id(&self) -> String {
        let digest = sha256_hex(&self.verifying_key_bytes());
        digest.get(..FINGERPRINT_HEX_LEN).unwrap_or("").to_owned()
    }

    /// Produce a detached Ed25519 signature over `message` encoded as 128 lowercase hex chars.
    #[must_use]
    pub fn sign_bytes(&self, message: &[u8]) -> String {
        let sig = self.inner.sign(message);
        hex::encode(sig.to_bytes())
    }
}

/// Fail-closed set of trusted Ed25519 public keys (64 hex chars) and/or 16-hex fingerprints.
///
/// Invalid, weak/small-order, or malformed entries are never accepted into the trust set,
/// and an empty or missing trust file fails closed for every signer.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrustList {
    public_keys: BTreeSet<String>,
    fingerprints: BTreeSet<String>,
}

impl TrustList {
    /// Construct an empty trust list (fails closed for all signers).
    #[must_use]
    pub fn empty() -> Self {
        Self::default()
    }

    /// Construct a trust list from normalized valid public keys (64 hex) or fingerprints (16 hex).
    ///
    /// Invalid or small-order weak keys are ignored (fail-closed).
    pub fn from_entries<I, S>(entries: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut list = Self::default();
        for entry in entries {
            list.insert_token(entry.as_ref().trim());
        }
        list
    }

    /// Parse trust list text (one key or fingerprint per line; `#` comments ignored).
    ///
    /// Only valid non-weak 64-hex Ed25519 public keys and valid 16-hex fingerprints are
    /// admitted; malformed or weak entries are never trusted.
    #[must_use]
    pub fn parse(content: &str) -> Self {
        let mut list = Self::default();
        for line in content.lines() {
            let body = line.split('#').next().unwrap_or("").trim();
            if body.is_empty() {
                continue;
            }
            if let Some(token) = body.split_whitespace().next() {
                list.insert_token(token);
            }
        }
        list
    }

    /// Load a trust list file from disk with bounded regular-file I/O (`O_NONBLOCK` on Unix).
    ///
    /// Missing files yield an empty (fail-closed) trust list. Non-regular files, oversized
    /// files (`> MAX_TRUST_LIST_BYTES`), or invalid UTF-8 fail closed with `SigningError`.
    pub fn load_from_path(path: &Path) -> Result<Self, SigningError> {
        let mut open_opts = OpenOptions::new();
        open_opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            open_opts.custom_flags(libc::O_NONBLOCK);
        }

        let file = match open_opts.open(path) {
            Ok(file) => file,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Self::empty()),
            Err(e) => return Err(SigningError::Io(e)),
        };

        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err(SigningError::UnsafeKeyFile {
                path: path.display().to_string(),
                reason: "trust list path is not a regular file".to_owned(),
            });
        }

        let mut buf = Vec::with_capacity(4096.min(MAX_TRUST_LIST_BYTES));
        let cap = (MAX_TRUST_LIST_BYTES as u64).saturating_add(1);
        file.take(cap).read_to_end(&mut buf)?;
        if buf.len() > MAX_TRUST_LIST_BYTES {
            return Err(SigningError::UnsafeKeyFile {
                path: path.display().to_string(),
                reason: format!("trust list exceeds maximum size ({MAX_TRUST_LIST_BYTES} bytes)"),
            });
        }

        let content = String::from_utf8(buf).map_err(|_| SigningError::UnsafeKeyFile {
            path: path.display().to_string(),
            reason: "trust list file is not valid UTF-8".to_owned(),
        })?;
        Ok(Self::parse(&content))
    }

    /// Return `true` iff `public_key_hex` is a valid non-weak 32-byte Ed25519 public key
    /// and either its full hex or its 16-hex SHA-256 fingerprint is present in this trust list.
    #[must_use]
    pub fn is_trusted(&self, public_key_hex: &str) -> bool {
        if self.is_empty() {
            return false;
        }
        let Ok((raw, _vk)) = decode_non_weak_verifying_key(public_key_hex) else {
            return false;
        };
        let normalized_pub = hex::encode(raw);
        if self.public_keys.contains(&normalized_pub) {
            return true;
        }
        let digest = sha256_hex(&raw);
        let fp = digest.get(..FINGERPRINT_HEX_LEN).unwrap_or("");
        self.fingerprints.contains(fp)
    }

    /// Number of valid trusted entries (public keys + fingerprints) in the trust list.
    #[must_use]
    pub fn len(&self) -> usize {
        self.public_keys
            .len()
            .saturating_add(self.fingerprints.len())
    }

    /// Whether the trust list is empty (fails closed for all signers).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.public_keys.is_empty() && self.fingerprints.is_empty()
    }

    fn insert_token(&mut self, token: &str) {
        if token.len() == PUBLIC_KEY_HEX_LEN {
            if let Ok((raw, _vk)) = decode_non_weak_verifying_key(token) {
                self.public_keys.insert(hex::encode(raw));
            }
        } else if token.len() == FINGERPRINT_HEX_LEN && token.bytes().all(|b| b.is_ascii_hexdigit())
        {
            self.fingerprints.insert(token.to_ascii_lowercase());
        }
    }
}

fn is_lowercase_hex_of_len(s: &str, expected_len: usize) -> bool {
    s.len() == expected_len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn decode_non_weak_verifying_key(
    public_key_hex: &str,
) -> Result<([u8; 32], VerifyingKey), SigningError> {
    if public_key_hex.len() != PUBLIC_KEY_HEX_LEN
        || !public_key_hex.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(SigningError::InvalidPublicKey(format!(
            "expected {PUBLIC_KEY_HEX_LEN} hex characters"
        )));
    }
    let raw =
        hex::decode(public_key_hex).map_err(|e| SigningError::InvalidPublicKey(e.to_string()))?;
    let pub_arr: [u8; 32] = raw
        .try_into()
        .map_err(|_| SigningError::InvalidPublicKey("expected 32 raw bytes".to_owned()))?;
    let verifying_key = VerifyingKey::from_bytes(&pub_arr)
        .map_err(|e| SigningError::InvalidPublicKey(e.to_string()))?;
    if verifying_key.is_weak() {
        return Err(SigningError::InvalidPublicKey(
            "small-order weak Ed25519 public key is forbidden".to_owned(),
        ));
    }
    Ok((pub_arr, verifying_key))
}

/// Compute the stable 16-hex-character signer fingerprint (`SHA-256(raw_pubkey)[..16]`)
/// of a 32-byte (64-hex-character) public key.
pub fn fingerprint(public_key_hex: &str) -> Result<String, SigningError> {
    if public_key_hex.len() != PUBLIC_KEY_HEX_LEN
        || !public_key_hex.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(SigningError::InvalidPublicKey(format!(
            "expected {PUBLIC_KEY_HEX_LEN} hex characters"
        )));
    }
    let raw =
        hex::decode(public_key_hex).map_err(|e| SigningError::InvalidPublicKey(e.to_string()))?;
    if raw.len() != 32 {
        return Err(SigningError::InvalidPublicKey(format!(
            "expected 32 raw bytes, got {}",
            raw.len()
        )));
    }
    let digest = sha256_hex(&raw);
    Ok(digest.get(..FINGERPRINT_HEX_LEN).unwrap_or("").to_owned())
}

/// Verify a detached Ed25519 signature strictly (`verify_strict`, rejecting small-order keys/points
/// and non-canonical malleable `S >= L` scalars). Never panics.
#[must_use]
pub fn verify_bytes(public_key_hex: &str, message: &[u8], signature_hex: &str) -> bool {
    let Ok((_raw, verifying_key)) = decode_non_weak_verifying_key(public_key_hex) else {
        return false;
    };
    if signature_hex.len() != SIGNATURE_HEX_LEN
        || !signature_hex.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return false;
    }
    let Ok(sig_raw) = hex::decode(signature_hex) else {
        return false;
    };
    let Ok(sig_arr): Result<[u8; 64], _> = sig_raw.try_into() else {
        return false;
    };
    let signature = Signature::from_bytes(&sig_arr);
    verifying_key.verify_strict(message, &signature).is_ok()
}

/// Load an existing Ed25519 keypair from `dir/ed25519.pem` or atomically generate one
/// (`0600` mode, `O_NOFOLLOW | O_EXCL`, race-free staging publication).
pub fn load_or_create_signer(dir: &Path) -> Result<SignerKey, SigningError> {
    ensure_private_dir(dir)?;
    let priv_path = dir.join(PRIVATE_KEY_FILENAME);

    match read_existing_signer(&priv_path) {
        Ok(Some(signer)) => Ok(signer),
        Ok(None) => create_and_write_signer(dir, &priv_path),
        Err(e) => Err(e),
    }
}

fn ensure_private_dir(dir: &Path) -> Result<(), SigningError> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => validate_keys_dir_metadata(dir, &meta),
        Err(e) if e.kind() == ErrorKind::NotFound => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(dir)?;
            }
            #[cfg(not(unix))]
            {
                fs::create_dir_all(dir)?;
            }
            let meta = fs::symlink_metadata(dir)?;
            validate_keys_dir_metadata(dir, &meta)
        }
        Err(e) => Err(SigningError::Io(e)),
    }
}

fn validate_keys_dir_metadata(dir: &Path, meta: &fs::Metadata) -> Result<(), SigningError> {
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(SigningError::UnsafeKeyFile {
            path: dir.display().to_string(),
            reason: "keys directory path must be a real directory, not a symlink or file"
                .to_owned(),
        });
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o7777;
        if (mode & 0o002 != 0) || (mode & 0o6000 != 0) {
            return Err(SigningError::UnsafeKeyFile {
                path: dir.display().to_string(),
                reason: format!(
                    "keys directory mode {mode:04o} must not be world-writable or setuid/setgid"
                ),
            });
        }
    }
    Ok(())
}

fn read_existing_signer(path: &Path) -> Result<Option<SignerKey>, SigningError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let open_res = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path);
        match open_res {
            Ok(file) => {
                let meta = file.metadata()?;
                if !meta.is_file() {
                    return Err(SigningError::UnsafeKeyFile {
                        path: path.display().to_string(),
                        reason: "key path is not a regular file".to_owned(),
                    });
                }
                let mode = meta.permissions().mode() & 0o7777;
                // Only owner read/write (0600) or owner read-only (0400) are permitted;
                // reject group/other access, execute bits, and special mode bits.
                if mode & 0o7177 != 0 {
                    return Err(SigningError::UnsafeKeyFile {
                        path: path.display().to_string(),
                        reason: format!(
                            "private key mode {mode:04o} is unsafe (must be 0600 or 0400)"
                        ),
                    });
                }
                read_bounded_pem_signer(file, path).map(Some)
            }
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
            Err(e) if e.raw_os_error() == Some(libc::ELOOP) => Err(SigningError::UnsafeKeyFile {
                path: path.display().to_string(),
                reason: "refusing to follow symlink for private key".to_owned(),
            }),
            Err(e) => Err(SigningError::Io(e)),
        }
    }

    #[cfg(not(unix))]
    {
        match fs::symlink_metadata(path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return Err(SigningError::UnsafeKeyFile {
                        path: path.display().to_string(),
                        reason: "refusing symlink or non-regular key file".to_owned(),
                    });
                }
                let file = OpenOptions::new().read(true).open(path)?;
                read_bounded_pem_signer(file, path).map(Some)
            }
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
            Err(e) => Err(SigningError::Io(e)),
        }
    }
}

fn read_bounded_pem_signer(file: fs::File, path: &Path) -> Result<SignerKey, SigningError> {
    let mut raw = Zeroizing::new(Vec::with_capacity(512));
    let cap = (MAX_KEY_FILE_BYTES as u64).saturating_add(1);
    file.take(cap).read_to_end(&mut raw)?;
    if raw.len() > MAX_KEY_FILE_BYTES {
        return Err(SigningError::UnsafeKeyFile {
            path: path.display().to_string(),
            reason: format!("private key file exceeds maximum size ({MAX_KEY_FILE_BYTES} bytes)"),
        });
    }
    let pem = std::str::from_utf8(&raw)
        .map_err(|_| SigningError::Pkcs8Error("private key file is not valid UTF-8".to_owned()))?;
    SignerKey::from_pkcs8_pem(pem)
}

/// RAII guard removing a temporary staging key file on drop unless disarmed.
struct TempKeyGuard {
    path: Option<PathBuf>,
}

impl TempKeyGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn cleanup_now(&mut self) {
        if let Some(p) = self.path.take() {
            let _ = fs::remove_file(p);
        }
    }
}

impl Drop for TempKeyGuard {
    fn drop(&mut self) {
        self.cleanup_now();
    }
}

fn create_and_write_signer(dir: &Path, path: &Path) -> Result<SignerKey, SigningError> {
    let signer = SignerKey::generate()?;
    let pem = signer.to_pkcs8_pem()?;

    let mut suffix_bytes = [0u8; 16];
    getrandom::fill(&mut suffix_bytes).map_err(|e| SigningError::RandomFailure(e.to_string()))?;
    let tmp_path = dir.join(format!(
        ".{PRIVATE_KEY_FILENAME}.tmp.{}",
        hex::encode(suffix_bytes)
    ));
    let mut guard = TempKeyGuard::new(tmp_path.clone());

    write_private_file_exclusive(&tmp_path, pem.as_bytes())?;

    // Publish atomically via `hard_link`: never overwrites an existing key, never follows a
    // symlink at `path`, and ensures concurrent readers never observe a half-written PEM file.
    match fs::hard_link(&tmp_path, path) {
        Ok(()) => {
            guard.cleanup_now();
            sync_parent_dir(dir);
            Ok(signer)
        }
        Err(e) if e.kind() == ErrorKind::AlreadyExists => {
            guard.cleanup_now();
            read_existing_signer(path)?.ok_or_else(|| {
                SigningError::Pkcs8Error("key disappeared during concurrent load".to_owned())
            })
        }
        Err(e) if e.kind() == ErrorKind::Unsupported => {
            guard.cleanup_now();
            write_private_file_direct_fallback(path, pem.as_bytes(), signer)
        }
        Err(e) => {
            guard.cleanup_now();
            Err(SigningError::Io(e))
        }
    }
}

fn write_private_file_exclusive(path: &Path, bytes: &[u8]) -> Result<(), SigningError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
            .map_err(|e| {
                if e.raw_os_error() == Some(libc::ELOOP) {
                    SigningError::UnsafeKeyFile {
                        path: path.display().to_string(),
                        reason: "refusing to create private key through symlink".to_owned(),
                    }
                } else {
                    SigningError::Io(e)
                }
            })?;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    }

    #[cfg(not(unix))]
    {
        let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    }
}

fn write_private_file_direct_fallback(
    path: &Path,
    bytes: &[u8],
    signer: SignerKey,
) -> Result<SignerKey, SigningError> {
    match write_private_file_exclusive(path, bytes) {
        Ok(()) => Ok(signer),
        Err(SigningError::Io(e)) if e.kind() == ErrorKind::AlreadyExists => {
            read_existing_signer(path)?.ok_or_else(|| {
                SigningError::Pkcs8Error("key disappeared during concurrent load".to_owned())
            })
        }
        Err(err) => Err(err),
    }
}

fn sync_parent_dir(dir: &Path) {
    #[cfg(unix)]
    {
        if let Ok(dir_handle) = fs::File::open(dir) {
            let _ = dir_handle.sync_all();
        }
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
}

/// Populate `algorithm`, `public_key`, `signer_id`, and `signature` on an `AcceptanceProof`.
///
/// Atomic on error: if canonical serialization fails, `proof` retains its prior fields.
pub fn sign_acceptance_proof(
    signer: &SignerKey,
    proof: &mut AcceptanceProof,
) -> Result<(), SigningError> {
    let prev_alg = std::mem::replace(&mut proof.algorithm, ALGORITHM_ED25519.to_owned());
    let prev_pub = std::mem::replace(&mut proof.public_key, signer.public_key_hex());
    let prev_id = std::mem::replace(&mut proof.signer_id, signer.signer_id());

    match proof.signed_bytes() {
        Ok(payload) => {
            proof.signature = signer.sign_bytes(&payload);
            Ok(())
        }
        Err(err) => {
            proof.algorithm = prev_alg;
            proof.public_key = prev_pub;
            proof.signer_id = prev_id;
            Err(SigningError::Canonical(err))
        }
    }
}

/// Verify a portable `AcceptanceProof` off-host against a fail-closed `TrustList`.
pub fn verify_acceptance(proof: &AcceptanceProof, trust: &TrustList) -> Result<(), Vec<String>> {
    verify_signed_envelope(
        &proof.algorithm,
        &proof.public_key,
        &proof.signer_id,
        &proof.signature,
        proof.signed_bytes(),
        trust,
    )
}

/// Populate `algorithm`, `public_key`, `signer_id`, and `signature` on a `VerifiedProof`.
///
/// Atomic on error: if canonical serialization fails, `proof` retains its prior fields.
pub fn sign_verified_proof(
    signer: &SignerKey,
    proof: &mut VerifiedProof,
) -> Result<(), SigningError> {
    let prev_alg = std::mem::replace(&mut proof.algorithm, ALGORITHM_ED25519.to_owned());
    let prev_pub = std::mem::replace(&mut proof.public_key, signer.public_key_hex());
    let prev_id = std::mem::replace(&mut proof.signer_id, signer.signer_id());

    match proof.signed_bytes() {
        Ok(payload) => {
            proof.signature = signer.sign_bytes(&payload);
            Ok(())
        }
        Err(err) => {
            proof.algorithm = prev_alg;
            proof.public_key = prev_pub;
            proof.signer_id = prev_id;
            Err(SigningError::Canonical(err))
        }
    }
}

/// Verify a countersigned `VerifiedProof` against a fail-closed `TrustList`.
pub fn verify_verified_proof(proof: &VerifiedProof, trust: &TrustList) -> Result<(), Vec<String>> {
    verify_signed_envelope(
        &proof.algorithm,
        &proof.public_key,
        &proof.signer_id,
        &proof.signature,
        proof.signed_bytes(),
        trust,
    )
}

/// Enforce all four independent verification checks:
/// 1. `algorithm == "ed25519"`
/// 2. `signature` verifies strictly (`verify_strict`) over canonical `signed_bytes`
///    against a canonical lowercase 64-hex non-weak Ed25519 `public_key`
/// 3. `signer_id == sha256(raw_pubkey)[..16]` (exact 16 lowercase hex chars)
/// 4. `public_key` is explicitly trusted by `trust` (missing/empty trust set fails closed)
fn verify_signed_envelope(
    algorithm: &str,
    public_key: &str,
    signer_id: &str,
    signature: &str,
    signed_bytes: Result<Vec<u8>, crate::error::CanonicalJsonError>,
    trust: &TrustList,
) -> Result<(), Vec<String>> {
    let mut problems = Vec::new();

    // Check 1: algorithm
    if algorithm != ALGORITHM_ED25519 {
        problems.push(format!("unsupported signature algorithm: {algorithm:?}"));
    }

    // Check 2: strict detached signature over canonical signed bytes
    let canonical_pub = is_lowercase_hex_of_len(public_key, PUBLIC_KEY_HEX_LEN);
    let canonical_sig = is_lowercase_hex_of_len(signature, SIGNATURE_HEX_LEN);
    if !canonical_pub {
        problems
            .push("embedded public_key must be 64 canonical lowercase hex characters".to_owned());
    }
    if signature.is_empty() {
        problems.push("proof is unsigned".to_owned());
    } else if !canonical_sig {
        problems.push("signature must be 128 canonical lowercase hex characters".to_owned());
    } else {
        match signed_bytes {
            Ok(bytes) => {
                if !canonical_pub || !verify_bytes(public_key, &bytes, signature) {
                    problems.push(
                        "signature does not verify strictly against embedded public key".to_owned(),
                    );
                }
            }
            Err(e) => problems.push(format!("failed to canonicalize signed bytes: {e}")),
        }
    }

    // Check 3: signer_id matches SHA-256(raw_pubkey)[..16]
    if !is_lowercase_hex_of_len(signer_id, FINGERPRINT_HEX_LEN) {
        problems.push("signer_id must be 16 canonical lowercase hex characters".to_owned());
    }
    match decode_non_weak_verifying_key(public_key) {
        Ok((raw, _vk)) => {
            let digest = sha256_hex(&raw);
            let fp = digest.get(..FINGERPRINT_HEX_LEN).unwrap_or("");
            if fp != signer_id {
                problems
                    .push("signer_id does not match fingerprint of embedded public key".to_owned());
            }
        }
        Err(e) => problems.push(format!("invalid embedded public key: {e}")),
    }

    // Check 4: explicit trust-list membership (fail-closed)
    if !canonical_pub || !trust.is_trusted(public_key) {
        problems.push("signer is not in the trust list".to_owned());
    }

    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems)
    }
}
