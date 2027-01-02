// SPDX-FileCopyrightText: Copyright (c) 2022 Quicr
// SPDX-License-Identifier: BSD-2-Clause

//! Signature and MAC algorithms used to protect CAT tokens.
//!
//! Provides the [`CryptographicAlgorithm`] trait and its three
//! implementations — [`Es256Algorithm`] (ECDSA P-256), [`Ps256Algorithm`]
//! (RSA-PSS), and [`HmacSha256Algorithm`] — together with the COSE algorithm
//! identifiers and a constant-time byte comparison helper. The `pqc`
//! feature adds `MlDsa65Algorithm` and `MlDsa87Algorithm` (FIPS 204) in
//! `mldsa`.
//!
//! The primitives themselves run on a pluggable [`CryptoProvider`]
//! (RustCrypto by default, BoringSSL with the `boringssl` feature); see
//! [`provider`] and `docs/CRYPTO-PROVIDERS.md`.

use crate::CatError;
use p256::ecdsa::{SigningKey, VerifyingKey};
use p256::pkcs8::{DecodePublicKey, Document, EncodePrivateKey, EncodePublicKey, SecretDocument};
use rsa::RsaPublicKey;
use rsa::traits::PublicKeyParts;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

#[cfg(feature = "boringssl")]
pub mod boringssl;
pub mod conformance;
#[cfg(feature = "pqc")]
pub mod mldsa;
pub mod provider;
pub mod rustcrypto;

#[cfg(feature = "boringssl")]
pub use boringssl::{BORINGSSL, BoringSslProvider};
pub use provider::{
    AeadAlgorithm, CryptoProvider, FIPS_ENFORCED, SignatureAlgorithm, SigningKeyHandle,
    VerifyingKeyHandle, builtin_provider, default_provider, install_default,
    is_single_der_sequence, require_fips_mode,
};
pub use rustcrypto::{RUST_CRYPTO, RustCryptoProvider};

#[cfg(feature = "pqc")]
pub use mldsa::{ALG_ML_DSA_65, ALG_ML_DSA_87, MlDsa65Algorithm, MlDsa87Algorithm};

pub use p256::ecdsa::VerifyingKey as Es256VerifyingKey;

/// COSE algorithm ID for HMAC 256/256 (RFC 8152 registration).
pub const ALG_HMAC256_256: i64 = 5;
/// COSE algorithm ID for ECDSA P-256 with SHA-256 (RFC 8152 registration).
pub const ALG_ES256: i64 = -7;
/// COSE algorithm ID for RSASSA-PSS with SHA-256 (RFC 8230 registration).
pub const ALG_PS256: i64 = -37;

/// Convert COSE algorithm ID to JOSE algorithm string.
///
/// This helps bridge between CWT (COSE) and DPoP (JOSE) representations.
pub fn cose_to_jose_algorithm(cose_alg: i64) -> Option<&'static str> {
    match cose_alg {
        ALG_HMAC256_256 => Some("HS256"),
        ALG_ES256 => Some("ES256"),
        ALG_PS256 => Some("PS256"),
        _ => None,
    }
}

/// Convert JOSE algorithm string to COSE algorithm ID.
///
/// This helps bridge between DPoP (JOSE) and CWT (COSE) representations.
pub fn jose_to_cose_algorithm(jose_alg: &str) -> Option<i64> {
    match jose_alg {
        "HS256" => Some(ALG_HMAC256_256),
        "ES256" => Some(ALG_ES256),
        "PS256" => Some(ALG_PS256),
        _ => None,
    }
}

/// Minimum RSA key size in bytes (2048 bits = 256 bytes)
pub const MIN_RSA_KEY_SIZE: usize = 256;
/// Maximum RSA key size in bytes (4096 bits = 512 bytes). Bounds the cost
/// an attacker-supplied key (e.g. a DPoP JWK) can impose on a verify.
pub const MAX_RSA_KEY_SIZE: usize = 512;

/// Minimum HMAC key length (112 bits, SP 800-131A) enforced by the `fips`
/// feature. Builds without `fips` accept any length.
pub const FIPS_MIN_HMAC_KEY_BYTES: usize = 14;

const HMAC_SHA256_TAG_BYTES: usize = 32;
const ES256_SIGNATURE_BYTES: usize = 64;
const PEM_LABEL_PRIVATE_KEY: &str = "PRIVATE KEY";
const PEM_LABEL_PUBLIC_KEY: &str = "PUBLIC KEY";

/// A signing/verification algorithm usable to protect a CWT.
pub trait CryptographicAlgorithm: Send + Sync {
    /// Sign `data`, returning the raw signature (or MAC) bytes.
    fn sign(&self, data: &[u8]) -> Result<Vec<u8>, CatError>;
    /// Verify `signature` over `data`, returning an error if it does not match.
    fn verify(&self, data: &[u8], signature: &[u8]) -> Result<(), CatError>;
    /// Return the COSE algorithm ID for this algorithm.
    fn algorithm_id(&self) -> i64;
}

/// A secret key wrapper that auto-zeroizes on drop
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretKey(Vec<u8>);

impl SecretKey {
    /// Borrow the raw key bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl std::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("SecretKey")
            .field(&format!("[{} bytes]", self.0.len()))
            .finish()
    }
}

/// HMAC-SHA256 signer/verifier; the key is zeroized on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct HmacSha256Algorithm {
    key: Vec<u8>,
    #[zeroize(skip)]
    provider: &'static dyn CryptoProvider,
}

impl HmacSha256Algorithm {
    /// Create an algorithm from raw key bytes, using the default provider.
    pub fn new(key: &[u8]) -> Self {
        Self::new_with_provider(key, default_provider())
    }

    /// Create an algorithm from raw key bytes bound to `provider`.
    pub fn new_with_provider(key: &[u8], provider: &'static dyn CryptoProvider) -> Self {
        Self {
            key: key.to_vec(),
            provider,
        }
    }

    /// Create from a SecretKey (preferred - auto-zeroizes on drop)
    pub fn from_secret_key(key: &SecretKey) -> Self {
        Self::new(&key.0)
    }

    /// Generate a new random key with auto-zeroize on drop
    pub fn generate_key() -> Result<SecretKey, CatError> {
        let mut key = SecretKey(vec![0u8; 32]);
        default_provider().fill_random(&mut key.0)?;
        Ok(key)
    }

    /// Name of the provider this key is bound to.
    pub fn provider_name(&self) -> &'static str {
        self.provider.name()
    }
}

impl HmacSha256Algorithm {
    /// The constructors cannot fail, so FIPS policy is checked per call.
    #[inline]
    fn check_policy(&self) -> Result<(), CatError> {
        if FIPS_ENFORCED {
            provider::check_policy(self.provider)?;
            if self.key.len() < FIPS_MIN_HMAC_KEY_BYTES {
                return Err(CatError::KeyOperationFailed(format!(
                    "HMAC key of {} bytes is below the FIPS minimum of {FIPS_MIN_HMAC_KEY_BYTES}",
                    self.key.len()
                )));
            }
        }
        Ok(())
    }
}

impl CryptographicAlgorithm for HmacSha256Algorithm {
    fn sign(&self, data: &[u8]) -> Result<Vec<u8>, CatError> {
        self.check_policy()?;
        Ok(self.provider.hmac_sha256(&self.key, data)?.to_vec())
    }

    fn verify(&self, data: &[u8], signature: &[u8]) -> Result<(), CatError> {
        self.check_policy()?;
        if signature.len() != HMAC_SHA256_TAG_BYTES {
            return Err(CatError::SignatureVerificationFailed);
        }
        // The expected tag is a valid forgery for `data` until compared;
        // wipe it on every exit path.
        let expected = Zeroizing::new(self.provider.hmac_sha256(&self.key, data)?);
        if constant_time_eq(expected.as_slice(), signature) {
            Ok(())
        } else {
            Err(CatError::SignatureVerificationFailed)
        }
    }

    fn algorithm_id(&self) -> i64 {
        ALG_HMAC256_256
    }
}

/// Decode a PEM block, requiring the given label.
fn decode_public_pem(pem: &str) -> Result<Document, CatError> {
    let (label, doc) = Document::from_pem(pem)
        .map_err(|e| CatError::KeyOperationFailed(format!("invalid PEM: {e}")))?;
    if label != PEM_LABEL_PUBLIC_KEY {
        return Err(CatError::KeyOperationFailed(format!(
            "expected PEM label '{PEM_LABEL_PUBLIC_KEY}', got '{label}'"
        )));
    }
    Ok(doc)
}

/// Decode a PKCS#8 PEM block into zeroizing storage.
fn decode_private_pem(pem: &str) -> Result<SecretDocument, CatError> {
    let (label, doc) = SecretDocument::from_pem(pem)
        .map_err(|e| CatError::KeyOperationFailed(format!("invalid private key PEM: {e}")))?;
    if label != PEM_LABEL_PRIVATE_KEY {
        return Err(CatError::KeyOperationFailed(format!(
            "expected PEM label '{PEM_LABEL_PRIVATE_KEY}', got '{label}'"
        )));
    }
    Ok(doc)
}

fn require_algorithm(
    actual: SignatureAlgorithm,
    expected: SignatureAlgorithm,
) -> Result<(), CatError> {
    if actual != expected {
        return Err(CatError::KeyOperationFailed(format!(
            "provider returned a {actual:?} key where {expected:?} was requested"
        )));
    }
    Ok(())
}

/// ES256 (ECDSA-P256-SHA256) signer/verifier.
///
/// Keys live in [`CryptoProvider`] handles, parsed once at construction.
/// The [`SigningKeyHandle`] contract requires the private scalar to be
/// wiped on drop; the marker `impl ZeroizeOnDrop` asserts that guarantee at
/// the crate boundary. The `p256` [`VerifyingKey`] copy is a public value
/// kept for [`Es256Algorithm::verifying_key`] and JWK conversion.
pub struct Es256Algorithm {
    signer: Option<Box<dyn SigningKeyHandle>>,
    verifier: Box<dyn VerifyingKeyHandle>,
    verifying_key: VerifyingKey,
    provider: &'static dyn CryptoProvider,
}

impl zeroize::ZeroizeOnDrop for Es256Algorithm {}

impl Es256Algorithm {
    /// Generate a fresh random P-256 key pair for signing and verification.
    pub fn new_with_key_pair() -> Result<Self, CatError> {
        Self::generate_with_provider(default_provider())
    }

    /// Generate a fresh random P-256 key pair inside `provider`.
    pub fn generate_with_provider(provider: &'static dyn CryptoProvider) -> Result<Self, CatError> {
        provider::check_policy(provider)?;
        Self::from_signer(
            provider,
            provider.generate_signing_key(SignatureAlgorithm::Es256)?,
        )
    }

    /// Build a signing+verifying algorithm from an existing key pair.
    ///
    /// Fails if `verifying_key` is not the public half of `signing_key`, so
    /// a mismatched pair can never sign tokens that its own verifier
    /// rejects (or, worse, that a different key's holder accepts).
    pub fn from_key_pair(
        signing_key: SigningKey,
        verifying_key: VerifyingKey,
    ) -> Result<Self, CatError> {
        if *signing_key.verifying_key() != verifying_key {
            return Err(CatError::KeyOperationFailed(
                "ES256 verifying key does not match signing key".to_string(),
            ));
        }
        let der = signing_key
            .to_pkcs8_der()
            .map_err(|e| CatError::KeyOperationFailed(format!("PKCS#8 encoding failed: {e}")))?;
        Self::from_private_key_der(der.as_bytes())
    }

    /// Build a verify-only algorithm from a public key.
    pub fn new_verifier(verifying_key: VerifyingKey) -> Result<Self, CatError> {
        // `verifying_key` is already a validated P-256 point, so skip the
        // `p256` re-parse: this constructor runs per DPoP proof.
        let der = verifying_key
            .to_public_key_der()
            .map_err(|e| CatError::KeyOperationFailed(format!("SPKI encoding failed: {e}")))?;
        Self::from_validated_parts(der.as_bytes(), verifying_key, default_provider())
    }

    /// Build a verify-only algorithm from a PEM-encoded SPKI public key.
    pub fn from_public_key_pem(pem: &str) -> Result<Self, CatError> {
        Self::from_public_key_der(decode_public_pem(pem)?.as_bytes())
    }

    /// Build a verify-only algorithm from a DER-encoded SPKI public key.
    pub fn from_public_key_der(der: &[u8]) -> Result<Self, CatError> {
        Self::from_public_key_der_with_provider(der, default_provider())
    }

    /// Build a verify-only algorithm from a DER SPKI public key, bound to
    /// `provider`.
    pub fn from_public_key_der_with_provider(
        der: &[u8],
        provider: &'static dyn CryptoProvider,
    ) -> Result<Self, CatError> {
        // Parse independently of the provider as a cross-check: a backend
        // that accepted a key `p256` rejects is a backend bug.
        let verifying_key = VerifyingKey::from_public_key_der(der)
            .map_err(|e| CatError::KeyOperationFailed(format!("invalid DER: {e}")))?;
        Self::from_validated_parts(der, verifying_key, provider)
    }

    fn from_validated_parts(
        der: &[u8],
        verifying_key: VerifyingKey,
        provider: &'static dyn CryptoProvider,
    ) -> Result<Self, CatError> {
        provider::check_policy(provider)?;
        let verifier = provider.verifying_key_from_spki_der(SignatureAlgorithm::Es256, der)?;
        require_algorithm(verifier.algorithm(), SignatureAlgorithm::Es256)?;
        Ok(Self {
            signer: None,
            verifier,
            verifying_key,
            provider,
        })
    }

    /// Load a PEM-encoded PKCS#8 private key into a full signing+verifying
    /// algorithm. The verifying key is derived from the private scalar, so
    /// this is the natural way for a token issuer to load its signing key
    /// from a file without taking a direct `p256` dependency.
    pub fn from_private_key_pem(pem: &str) -> Result<Self, CatError> {
        Self::from_private_key_der(decode_private_pem(pem)?.as_bytes())
    }

    /// Load a DER-encoded PKCS#8 private key into a full signing+verifying
    /// algorithm. Symmetric with [`Es256Algorithm::from_public_key_der`] for
    /// deployments that store keys as raw DER bytes (e.g. from a secret
    /// manager).
    pub fn from_private_key_der(der: &[u8]) -> Result<Self, CatError> {
        Self::from_private_key_der_with_provider(der, default_provider())
    }

    /// Load a DER PKCS#8 private key into `provider`.
    pub fn from_private_key_der_with_provider(
        der: &[u8],
        provider: &'static dyn CryptoProvider,
    ) -> Result<Self, CatError> {
        provider::check_policy(provider)?;
        Self::from_signer(
            provider,
            provider.signing_key_from_pkcs8_der(SignatureAlgorithm::Es256, der)?,
        )
    }

    fn from_signer(
        provider: &'static dyn CryptoProvider,
        signer: Box<dyn SigningKeyHandle>,
    ) -> Result<Self, CatError> {
        require_algorithm(signer.algorithm(), SignatureAlgorithm::Es256)?;
        let spki = signer.public_key_spki_der()?;
        let mut alg = Self::from_public_key_der_with_provider(&spki, provider)?;
        alg.signer = Some(signer);
        Ok(alg)
    }

    /// Borrow the P-256 public verifying key.
    pub fn verifying_key(&self) -> &VerifyingKey {
        &self.verifying_key
    }

    /// Name of the provider this key is bound to.
    pub fn provider_name(&self) -> &'static str {
        self.provider.name()
    }
}

impl CryptographicAlgorithm for Es256Algorithm {
    fn sign(&self, data: &[u8]) -> Result<Vec<u8>, CatError> {
        let signer = self
            .signer
            .as_ref()
            .ok_or_else(|| CatError::KeyOperationFailed("No signing key available".to_string()))?;
        let sig = signer.sign(data)?;
        if sig.len() != ES256_SIGNATURE_BYTES {
            return Err(CatError::KeyOperationFailed(format!(
                "provider '{}' produced a {}-byte ES256 signature",
                self.provider.name(),
                sig.len()
            )));
        }
        Ok(sig)
    }

    fn verify(&self, data: &[u8], signature: &[u8]) -> Result<(), CatError> {
        if signature.len() != ES256_SIGNATURE_BYTES {
            return Err(CatError::SignatureVerificationFailed);
        }
        self.verifier.verify(data, signature)
    }

    fn algorithm_id(&self) -> i64 {
        ALG_ES256
    }
}

/// PS256 (RSASSA-PSS-SHA256) signer/verifier.
///
/// Keys live in [`CryptoProvider`] handles; see [`Es256Algorithm`] for the
/// zeroization contract. Modulus size is enforced here, for every
/// provider, to [`MIN_RSA_KEY_SIZE`]..=[`MAX_RSA_KEY_SIZE`] bytes.
pub struct Ps256Algorithm {
    signer: Option<Box<dyn SigningKeyHandle>>,
    verifier: Box<dyn VerifyingKeyHandle>,
    public_key: RsaPublicKey,
    provider: &'static dyn CryptoProvider,
}

impl zeroize::ZeroizeOnDrop for Ps256Algorithm {}

impl Ps256Algorithm {
    /// Generate a fresh random 2048-bit RSA key pair for signing and verification.
    pub fn new_with_key_pair() -> Result<Self, CatError> {
        Self::generate_with_provider(default_provider())
    }

    /// Generate a fresh random 2048-bit RSA key pair inside `provider`.
    pub fn generate_with_provider(provider: &'static dyn CryptoProvider) -> Result<Self, CatError> {
        provider::check_policy(provider)?;
        Self::from_signer(
            provider,
            provider.generate_signing_key(SignatureAlgorithm::Ps256)?,
        )
    }

    /// Build a verify-only algorithm from an RSA public key.
    ///
    /// Rejects keys smaller than [`MIN_RSA_KEY_SIZE`] (2048 bits).
    pub fn new_verifier(public_key: RsaPublicKey) -> Result<Self, CatError> {
        check_rsa_size(&public_key)?;
        let der = public_key
            .to_public_key_der()
            .map_err(|e| CatError::KeyOperationFailed(format!("SPKI encoding failed: {e}")))?;
        Self::from_public_key_der(der.as_bytes())
    }

    /// Build a verify-only algorithm from a PEM-encoded SPKI public key.
    pub fn from_public_key_pem(pem: &str) -> Result<Self, CatError> {
        Self::from_public_key_der(decode_public_pem(pem)?.as_bytes())
    }

    /// Build a verify-only algorithm from a DER-encoded SPKI public key.
    pub fn from_public_key_der(der: &[u8]) -> Result<Self, CatError> {
        Self::from_public_key_der_with_provider(der, default_provider())
    }

    /// Build a verify-only algorithm from a DER SPKI public key, bound to
    /// `provider`.
    pub fn from_public_key_der_with_provider(
        der: &[u8],
        provider: &'static dyn CryptoProvider,
    ) -> Result<Self, CatError> {
        // Policy first: never hand an out-of-bounds modulus to a backend.
        provider::check_policy(provider)?;
        let public_key = RsaPublicKey::from_public_key_der(der)
            .map_err(|e| CatError::KeyOperationFailed(format!("invalid RSA public key: {e}")))?;
        check_rsa_size(&public_key)?;
        let verifier = provider.verifying_key_from_spki_der(SignatureAlgorithm::Ps256, der)?;
        require_algorithm(verifier.algorithm(), SignatureAlgorithm::Ps256)?;
        Ok(Self {
            signer: None,
            verifier,
            public_key,
            provider,
        })
    }

    /// Load a PEM-encoded PKCS#8 RSA private key.
    pub fn from_private_key_pem(pem: &str) -> Result<Self, CatError> {
        Self::from_private_key_der(decode_private_pem(pem)?.as_bytes())
    }

    /// Load a DER-encoded PKCS#8 RSA private key.
    pub fn from_private_key_der(der: &[u8]) -> Result<Self, CatError> {
        Self::from_private_key_der_with_provider(der, default_provider())
    }

    /// Load a DER PKCS#8 RSA private key into `provider`.
    pub fn from_private_key_der_with_provider(
        der: &[u8],
        provider: &'static dyn CryptoProvider,
    ) -> Result<Self, CatError> {
        provider::check_policy(provider)?;
        Self::from_signer(
            provider,
            provider.signing_key_from_pkcs8_der(SignatureAlgorithm::Ps256, der)?,
        )
    }

    fn from_signer(
        provider: &'static dyn CryptoProvider,
        signer: Box<dyn SigningKeyHandle>,
    ) -> Result<Self, CatError> {
        require_algorithm(signer.algorithm(), SignatureAlgorithm::Ps256)?;
        let spki = signer.public_key_spki_der()?;
        let mut alg = Self::from_public_key_der_with_provider(&spki, provider)?;
        alg.signer = Some(signer);
        Ok(alg)
    }

    /// Borrow the RSA public key.
    pub fn public_key(&self) -> &RsaPublicKey {
        &self.public_key
    }

    /// Name of the provider this key is bound to.
    pub fn provider_name(&self) -> &'static str {
        self.provider.name()
    }
}

fn check_rsa_size(key: &RsaPublicKey) -> Result<(), CatError> {
    let size = key.size();
    if !(MIN_RSA_KEY_SIZE..=MAX_RSA_KEY_SIZE).contains(&size) {
        return Err(CatError::KeyOperationFailed(format!(
            "RSA key size {size} bytes outside allowed range {MIN_RSA_KEY_SIZE}..={MAX_RSA_KEY_SIZE} bytes (2048-4096 bits)"
        )));
    }
    Ok(())
}

impl CryptographicAlgorithm for Ps256Algorithm {
    fn sign(&self, data: &[u8]) -> Result<Vec<u8>, CatError> {
        let signer = self
            .signer
            .as_ref()
            .ok_or_else(|| CatError::KeyOperationFailed("No signing key available".to_string()))?;
        let sig = signer.sign(data)?;
        if sig.len() != self.public_key.size() {
            return Err(CatError::KeyOperationFailed(format!(
                "provider '{}' produced a {}-byte PS256 signature",
                self.provider.name(),
                sig.len()
            )));
        }
        Ok(sig)
    }

    fn verify(&self, data: &[u8], signature: &[u8]) -> Result<(), CatError> {
        if signature.len() != self.public_key.size() {
            return Err(CatError::SignatureVerificationFailed);
        }
        self.verifier.verify(data, signature)
    }

    fn algorithm_id(&self) -> i64 {
        ALG_PS256
    }
}

/// Build the COSE `Sig_structure`/`MAC_structure` bytes to be signed or MAC'd
/// for the given algorithm, protected header, and payload.
pub fn create_signing_input(
    header_protected: &[u8],
    payload: &[u8],
    alg_id: i64,
) -> Result<Vec<u8>, CatError> {
    let context = cose_context_string(alg_id);
    create_cose_structure(context, header_protected, payload)
}

fn cose_context_string(alg_id: i64) -> &'static str {
    match alg_id {
        ALG_HMAC256_256 => "MAC0",
        _ => "Signature1",
    }
}

fn create_cose_structure(
    context: &str,
    body_protected: &[u8],
    payload: &[u8],
) -> Result<Vec<u8>, CatError> {
    let structure = ciborium::Value::Array(vec![
        ciborium::Value::Text(context.to_string()),
        ciborium::Value::Bytes(body_protected.to_vec()),
        ciborium::Value::Bytes(vec![]), // external_aad
        ciborium::Value::Bytes(payload.to_vec()),
    ]);
    let mut buf = Vec::new();
    ciborium::ser::into_writer(&structure, &mut buf)
        .map_err(|e| CatError::InvalidCbor(e.to_string()))?;
    Ok(buf)
}

/// Compute the SHA-256 digest of `data`.
///
/// Runs on the [`default_provider`].
pub fn hash_sha256(data: &[u8]) -> Vec<u8> {
    default_provider().sha256(data).to_vec()
}

/// Constant-time byte-slice equality — prevents byte-by-byte timing
/// disclosure of the compared value.
///
/// The comparison is done by ORing `x ^ y` across every byte pair and
/// checking the accumulated bits at the end, so no branch in the inner
/// loop depends on the value of the compared bytes.
///
/// The length check is *not* constant-time: unequal lengths short-circuit
/// to `false`. Every caller inside this crate compares values whose byte
/// length is public (JWK thumbprints fixed at 32 bytes, signatures fixed
/// by algorithm, access-token hashes fixed at 32 bytes, DER SPKI bytes
/// whose length is determined by the peer's certificate). This helper
/// therefore does not attempt to hide length from the timing side; do NOT
/// use it to compare variable-length secrets where the length itself
/// would leak information the attacker cannot otherwise learn.
#[inline]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    // Fold every byte pair into an accumulator so the loop's timing
    // depends only on `a.len()`, not on the position of the first
    // mismatched byte.
    let mut diff: u8 = 0;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    // Read the accumulator through a volatile pointer to defeat overly
    // clever LLVM optimizations that could otherwise reintroduce an
    // early-exit branch. Belt-and-suspenders — every current backend
    // already generates a straight-line xor/or loop, but the volatile
    // read pins that behavior.
    // Safety: `&diff` is a valid pointer to an `u8` on the stack.
    let observed = unsafe { std::ptr::read_volatile(&diff as *const u8) };
    observed == 0
}
