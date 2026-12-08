//! Ed25519 key storage (`0600` PKCS#8 PEM + `O_NOFOLLOW`), strict signing/verification,
//! and fail-closed trust lists for portable `AcceptanceProof` and `VerifiedProof`.

use std::collections::BTreeSet;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::Path;

use ed25519_dalek::pkcs8::{DecodePrivateKey, EncodePrivateKey};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use pkcs8::LineEnding;
use zeroize::Zeroizing;

use crate::canonical::sha256_hex;
use crate::error::SigningError;
use crate::models::{AcceptanceProof, VerifiedProof};

/// Supported asymmetric signature algorithm name.
pub const ALGORITHM_ED25519: &str = "ed25519";

/// Default private key filename inside a keys directory.
pub const PRIVATE_KEY_FILENAME: &str = "ed25519.pem";

/// Loaded Ed25519 signing keypair. Private material is zeroized on drop and redacted in `Debug`.
pub struct SignerKey {
    inner: SigningKey,
}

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
        getrandom::fill(seed.as_mut())
            .map_err(|e| SigningError::RandomFailure(e.to_string()))?;
        Ok(Self {
            inner: SigningKey::from_bytes(&seed),
        })
    }

    /// Parse a PKCS#8 PEM-encoded Ed25519 private key.
    pub fn from_pkcs8_pem(pem: &str) -> Result<Self, SigningError> {
        let inner = SigningKey::from_pkcs8_pem(pem)
            .map_err(|e| SigningError::Pkcs8Error(e.to_string()))?;
        Ok(Self { inner })
    }

    /// Encode this signing key as PKCS#8 PEM.
    pub fn to_pkcs8_pem(&self) -> Result<Zeroizing<String>, SigningError> {
        self.inner
            .to_pkcs8_pem(LineEnding::LF)
            .map_err(|e| SigningError::Pkcs8Error(e.to_string()))
    }

    /// Return the raw 32-byte Ed25519 public key encoded as 64 lowercase hex characters.
    #[must_use]
    pub fn public_key_hex(&self) -> String {
        hex::encode(self.inner.verifying_key().to_bytes())
    }

    /// Return the stable 16-hex-character key fingerprint (`SHA-256(raw_pubkey)[..16]`).
    #[must_use]
    pub fn signer_id(&self) -> String {
        let digest = sha256_hex(&self.inner.verifying_key().to_bytes());
        digest.get(..16).unwrap_or("").to_owned()
    }

    /// Produce a detached Ed25519 signature over `message` encoded as 128 lowercase hex chars.
    #[must_use]
    pub fn sign_bytes(&self, message: &[u8]) -> String {
        let sig = self.inner.sign(message);
        hex::encode(sig.to_bytes())
    }
}

/// Fail-closed set of trusted Ed25519 public keys and/or 16-hex fingerprints.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrustList {
    entries: BTreeSet<String>,
}

impl TrustList {
    /// Construct an empty trust list (fails closed for all signers).
    #[must_use]
    pub fn empty() -> Self {
        Self::default()
    }

    /// Construct a trust list from normalized keys or fingerprints.
    pub fn from_entries<I, S>(entries: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut set = BTreeSet::new();
        for entry in entries {
            let trimmed = entry.as_ref().trim().to_ascii_lowercase();
            if !trimmed.is_empty() {
                set.insert(trimmed);
            }
        }
        Self { entries: set }
    }

    /// Parse trust list text (one key or fingerprint per line; `#` comments ignored).
    #[must_use]
    pub fn parse(content: &str) -> Self {
        let mut set = BTreeSet::new();
        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if let Some(token) = trimmed.split_whitespace().next() {
                set.insert(token.to_ascii_lowercase());
            }
        }
        Self { entries: set }
    }

    /// Load a trust list file from disk. Missing files yield an empty (fail-closed) trust list.
    pub fn load_from_path(path: &Path) -> Result<Self, SigningError> {
        match fs::read_to_string(path) {
            Ok(content) => Ok(Self::parse(&content)),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(Self::empty()),
            Err(e) => Err(SigningError::Io(e)),
        }
    }

    /// Return true iff `public_key_hex` or its fingerprint is present in this trust list.
    #[must_use]
    pub fn is_trusted(&self, public_key_hex: &str) -> bool {
        if self.entries.is_empty() {
            return false;
        }
        let normalized = public_key_hex.trim().to_ascii_lowercase();
        if self.entries.contains(&normalized) {
            return true;
        }
        match fingerprint(&normalized) {
            Ok(fp) => self.entries.contains(&fp),
            Err(_) => false,
        }
    }

    /// Number of entries in the trust list.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the trust list is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Compute the stable 16-hex-character signer fingerprint of a 32-byte hex public key.
pub fn fingerprint(public_key_hex: &str) -> Result<String, SigningError> {
    let raw = hex::decode(public_key_hex.trim())
        .map_err(|e| SigningError::InvalidPublicKey(e.to_string()))?;
    if raw.len() != 32 {
        return Err(SigningError::InvalidPublicKey(format!(
            "expected 32 raw bytes, got {}",
            raw.len()
        )));
    }
    let digest = sha256_hex(&raw);
    Ok(digest.get(..16).unwrap_or("").to_owned())
}

/// Verify a detached Ed25519 signature strictly (`verify_strict`). Never panics.
#[must_use]
pub fn verify_bytes(public_key_hex: &str, message: &[u8], signature_hex: &str) -> bool {
    let Ok(pub_raw) = hex::decode(public_key_hex.trim()) else {
        return false;
    };
    let Ok(pub_arr): Result<[u8; 32], _> = pub_raw.try_into() else {
        return false;
    };
    let Ok(verifying_key) = VerifyingKey::from_bytes(&pub_arr) else {
        return false;
    };

    let Ok(sig_raw) = hex::decode(signature_hex.trim()) else {
        return false;
    };
    let Ok(sig_arr): Result<[u8; 64], _> = sig_raw.try_into() else {
        return false;
    };
    let signature = Signature::from_bytes(&sig_arr);
    verifying_key.verify_strict(message, &signature).is_ok()
}

/// Load an existing Ed25519 keypair from `dir/ed25519.pem` or atomically generate one (`0600`, `O_NOFOLLOW`).
pub fn load_or_create_signer(dir: &Path) -> Result<SignerKey, SigningError> {
    ensure_private_dir(dir)?;
    let priv_path = dir.join(PRIVATE_KEY_FILENAME);

    match read_existing_signer(&priv_path) {
        Ok(Some(signer)) => Ok(signer),
        Ok(None) => create_and_write_signer(&priv_path),
        Err(e) => Err(e),
    }
}

fn ensure_private_dir(dir: &Path) -> Result<(), SigningError> {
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
    Ok(())
}

fn read_existing_signer(path: &Path) -> Result<Option<SignerKey>, SigningError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let open_res = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path);
        match open_res {
            Ok(mut file) => {
                let meta = file.metadata()?;
                if !meta.is_file() {
                    return Err(SigningError::UnsafeKeyFile {
                        path: path.display().to_string(),
                        reason: "key path is not a regular file".to_owned(),
                    });
                }
                let mode = meta.permissions().mode() & 0o777;
                if mode & 0o077 != 0 {
                    return Err(SigningError::UnsafeKeyFile {
                        path: path.display().to_string(),
                        reason: format!(
                            "private key mode {mode:04o} is accessible by group or others (must be 0600)"
                        ),
                    });
                }
                let mut pem = Zeroizing::new(String::new());
                file.read_to_string(&mut pem)?;
                SignerKey::from_pkcs8_pem(&pem).map(Some)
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
                let mut file = OpenOptions::new().read(true).open(path)?;
                let mut pem = Zeroizing::new(String::new());
                file.read_to_string(&mut pem)?;
                SignerKey::from_pkcs8_pem(&pem).map(Some)
            }
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
            Err(e) => Err(SigningError::Io(e)),
        }
    }
}

fn create_and_write_signer(path: &Path) -> Result<SignerKey, SigningError> {
    let signer = SignerKey::generate()?;
    let pem = signer.to_pkcs8_pem()?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let open_res = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path);
        match open_res {
            Ok(mut file) => {
                file.write_all(pem.as_bytes())?;
                file.sync_all()?;
                file.set_permissions(fs::Permissions::from_mode(0o600))?;
                Ok(signer)
            }
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                read_existing_signer(path)?.ok_or_else(|| {
                    SigningError::Pkcs8Error("key disappeared during concurrent load".to_owned())
                })
            }
            Err(e) if e.raw_os_error() == Some(libc::ELOOP) => Err(SigningError::UnsafeKeyFile {
                path: path.display().to_string(),
                reason: "refusing to create private key through symlink".to_owned(),
            }),
            Err(e) => Err(SigningError::Io(e)),
        }
    }

    #[cfg(not(unix))]
    {
        match OpenOptions::new().write(true).create_new(true).open(path) {
            Ok(mut file) => {
                file.write_all(pem.as_bytes())?;
                file.sync_all()?;
                Ok(signer)
            }
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                read_existing_signer(path)?.ok_or_else(|| {
                    SigningError::Pkcs8Error("key disappeared during concurrent load".to_owned())
                })
            }
            Err(e) => Err(SigningError::Io(e)),
        }
    }
}

/// Populate `algorithm`, `public_key`, `signer_id`, and `signature` on an `AcceptanceProof`.
pub fn sign_acceptance_proof(
    signer: &SignerKey,
    proof: &mut AcceptanceProof,
) -> Result<(), SigningError> {
    proof.algorithm = ALGORITHM_ED25519.to_owned();
    proof.public_key = signer.public_key_hex();
    proof.signer_id = signer.signer_id();
    let payload = proof.signed_bytes()?;
    proof.signature = signer.sign_bytes(&payload);
    Ok(())
}

/// Verify a portable `AcceptanceProof` off-host against a fail-closed `TrustList`.
pub fn verify_acceptance(
    proof: &AcceptanceProof,
    trust: &TrustList,
) -> Result<(), Vec<String>> {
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
pub fn sign_verified_proof(
    signer: &SignerKey,
    proof: &mut VerifiedProof,
) -> Result<(), SigningError> {
    proof.algorithm = ALGORITHM_ED25519.to_owned();
    proof.public_key = signer.public_key_hex();
    proof.signer_id = signer.signer_id();
    let payload = proof.signed_bytes()?;
    proof.signature = signer.sign_bytes(&payload);
    Ok(())
}

/// Verify a countersigned `VerifiedProof` against a fail-closed `TrustList`.
pub fn verify_verified_proof(
    proof: &VerifiedProof,
    trust: &TrustList,
) -> Result<(), Vec<String>> {
    verify_signed_envelope(
        &proof.algorithm,
        &proof.public_key,
        &proof.signer_id,
        &proof.signature,
        proof.signed_bytes(),
        trust,
    )
}

fn verify_signed_envelope(
    algorithm: &str,
    public_key: &str,
    signer_id: &str,
    signature: &str,
    signed_bytes: Result<Vec<u8>, crate::error::CanonicalJsonError>,
    trust: &TrustList,
) -> Result<(), Vec<String>> {
    let mut problems = Vec::new();
    if algorithm != ALGORITHM_ED25519 {
        problems.push(format!("unsupported signature algorithm: {algorithm:?}"));
    }
    if signature.is_empty() {
        problems.push("proof is unsigned".to_owned());
    } else {
        match signed_bytes {
            Ok(bytes) => {
                if !verify_bytes(public_key, &bytes, signature) {
                    problems.push(
                        "signature does not verify strictly against embedded public key".to_owned(),
                    );
                }
            }
            Err(e) => problems.push(format!("failed to canonicalize signed bytes: {e}")),
        }
    }
    match fingerprint(public_key) {
        Ok(fp) => {
            if fp != signer_id {
                problems.push("signer_id does not match fingerprint of embedded public key".to_owned());
            }
        }
        Err(e) => problems.push(format!("invalid embedded public key: {e}")),
    }
    if !trust.is_trusted(public_key) {
        problems.push("signer is not in the trust list".to_owned());
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems)
    }
}
