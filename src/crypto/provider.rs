// SPDX-FileCopyrightText: Copyright (c) 2022 Quicr
// SPDX-License-Identifier: BSD-2-Clause

//! Pluggable cryptographic backend.
//!
//! Every cryptographic primitive cat-token executes — hashing, HMAC,
//! ECDSA/RSA-PSS sign and verify, AES-GCM, and the CSPRNG — is routed
//! through a [`CryptoProvider`]; with the `pqc` feature that includes
//! ML-DSA-65 and ML-DSA-87. Two providers ship with the crate:
//!
//! - [`RustCryptoProvider`](super::rustcrypto::RustCryptoProvider) — pure
//!   Rust (`p256`, `rsa`, `sha2`, `hmac`, `aes-gcm`, `getrandom`). Always
//!   compiled.
//! - [`BoringSslProvider`](super::boringssl::BoringSslProvider) — Cloudflare's
//!   [`boring`](https://github.com/cloudflare/boring) bindings to BoringSSL.
//!   Compiled with the `boringssl` feature.
//!
//! Adding another library (mbedTLS, CiscoSSL, an HSM/PKCS#11 bridge, …) means
//! implementing this trait plus the two key-handle traits; nothing else in
//! the crate changes. See `docs/CRYPTO-PROVIDERS.md` for the full contract.
//!
//! # Split of responsibilities
//!
//! The provider supplies *mechanism*; the crate keeps *policy*. Signature
//! length checks, RSA modulus bounds, key/algorithm binding, COSE structure
//! construction and constant-time MAC comparison all live in the crate and
//! apply identically to every provider, so a new backend cannot weaken them.
//!
//! # Selecting a provider
//!
//! The process-wide default is resolved once, on first use:
//!
//! 1. whatever was passed to [`install_default`] before that first use, else
//! 2. BoringSSL when the `boringssl` feature is enabled, else
//! 3. RustCrypto.
//!
//! The choice is then frozen for the life of the process: a later
//! [`install_default`] call fails instead of silently switching backends
//! under live keys. Individual keys can still be bound to a specific
//! provider through the `*_with_provider` constructors on the algorithm
//! types.
//!
//! # FIPS mode
//!
//! With the `fips` feature, BoringSSL is built as its FIPS module in FIPS
//! mode, and only providers whose [`CryptoProvider::fips_mode`] returns true
//! may run anything: [`install_default`] and every `*_with_provider`
//! constructor refuse any other provider (RustCrypto included), and
//! resolving the built-in default panics if BoringSSL is not actually in
//! FIPS mode. Call [`require_fips_mode`] at startup to check this without
//! panicking. This is defence in depth, not a FIPS 140 validation claim; see
//! `docs/CRYPTO-PROVIDERS.md`.

use crate::CatError;
use std::sync::OnceLock;

/// Signature algorithms a provider can implement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SignatureAlgorithm {
    /// ECDSA over P-256 with SHA-256. Signatures are the 64-byte COSE
    /// `r || s` form (RFC 9053 §2.1), never DER.
    Es256,
    /// RSASSA-PSS with SHA-256, MGF1-SHA-256 and a 32-byte salt
    /// (RFC 8230 §2). Signatures are exactly the modulus length.
    Ps256,
    /// ML-DSA-65 (FIPS 204), pure mode with an empty context string
    /// (RFC 9964). Signatures are exactly 3309 bytes; keys use the RFC 9881
    /// SPKI and seed-only PKCS#8 encodings (see [`super::mldsa`]).
    #[cfg(feature = "pqc")]
    MlDsa65,
    /// ML-DSA-87 (FIPS 204), as [`Self::MlDsa65`] at NIST category 5 (the
    /// CNSA 2.0 parameter set). Signatures are exactly 4627 bytes.
    #[cfg(feature = "pqc")]
    MlDsa87,
}

impl SignatureAlgorithm {
    /// The COSE algorithm identifier for this algorithm.
    pub const fn cose_id(self) -> i64 {
        match self {
            SignatureAlgorithm::Es256 => super::ALG_ES256,
            SignatureAlgorithm::Ps256 => super::ALG_PS256,
            #[cfg(feature = "pqc")]
            SignatureAlgorithm::MlDsa65 => super::mldsa::ALG_ML_DSA_65,
            #[cfg(feature = "pqc")]
            SignatureAlgorithm::MlDsa87 => super::mldsa::ALG_ML_DSA_87,
        }
    }
}

/// AEAD content-encryption algorithms a provider can implement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum AeadAlgorithm {
    /// AES-128-GCM with a 96-bit nonce and 128-bit tag.
    Aes128Gcm,
    /// AES-256-GCM with a 96-bit nonce and 128-bit tag.
    Aes256Gcm,
}

impl AeadAlgorithm {
    /// Required key length in bytes.
    pub const fn key_len(self) -> usize {
        match self {
            AeadAlgorithm::Aes128Gcm => 16,
            AeadAlgorithm::Aes256Gcm => 32,
        }
    }

    /// Required nonce length in bytes.
    pub const fn nonce_len(self) -> usize {
        12
    }

    /// Authentication tag length in bytes, appended to the ciphertext.
    pub const fn tag_len(self) -> usize {
        16
    }
}

/// A private signing key owned by a provider.
///
/// Implementations must wipe private key material when dropped and must be
/// safe to use concurrently from multiple threads through `&self`.
pub trait SigningKeyHandle: Send + Sync {
    /// The algorithm this key signs with.
    fn algorithm(&self) -> SignatureAlgorithm;

    /// Sign `msg` (the full COSE `Sig_structure`, not a digest), returning
    /// the signature in the format documented on [`SignatureAlgorithm`].
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, CatError>;

    /// The matching public key as DER `SubjectPublicKeyInfo`.
    fn public_key_spki_der(&self) -> Result<Vec<u8>, CatError>;
}

/// A public verification key owned by a provider.
///
/// Implementations must be safe to use concurrently through `&self`.
pub trait VerifyingKeyHandle: Send + Sync {
    /// The algorithm this key verifies.
    fn algorithm(&self) -> SignatureAlgorithm;

    /// Verify `signature` over `msg` (the full COSE `Sig_structure`).
    ///
    /// Must return [`CatError::SignatureVerificationFailed`] for every
    /// signature that does not verify, including malformed encodings, and
    /// must never return `Ok` for one that does not.
    fn verify(&self, msg: &[u8], signature: &[u8]) -> Result<(), CatError>;

    /// This public key as DER `SubjectPublicKeyInfo`.
    fn spki_der(&self) -> Result<Vec<u8>, CatError>;
}

/// A cryptographic backend.
///
/// Implementations are expected to be stateless unit structs stored in a
/// `static`, so callers can hand out `&'static dyn CryptoProvider` without
/// reference counting. All methods must be safe to call concurrently.
///
/// Key import validates the key fully (curve membership, point on curve,
/// RSA key consistency) and rejects keys of the wrong algorithm. Key
/// material is exchanged only as DER — PKCS#8 for private keys, SPKI for
/// public keys — because every mainstream library parses both natively.
pub trait CryptoProvider: Send + Sync + 'static {
    /// Short stable identifier, e.g. `"rustcrypto"` or `"boringssl"`.
    fn name(&self) -> &'static str;

    /// True only when every primitive this provider executes runs inside a
    /// FIPS 140 cryptographic module operating in its FIPS mode.
    ///
    /// With the crate's `fips` feature, providers returning false are
    /// refused. The default is false.
    fn fips_mode(&self) -> bool {
        false
    }

    /// SHA-256 of `data`.
    fn sha256(&self, data: &[u8]) -> [u8; 32];

    /// SHA-512/256 (FIPS 180-4) of `data`.
    fn sha512_256(&self, data: &[u8]) -> [u8; 32];

    /// HMAC-SHA-256 of `data` under `key`.
    ///
    /// Comparing a received tag is the crate's job (in constant time); the
    /// provider only computes.
    fn hmac_sha256(&self, key: &[u8], data: &[u8]) -> Result<[u8; 32], CatError>;

    /// Fill `buf` from a cryptographically secure RNG.
    ///
    /// Must fail rather than return predictable bytes.
    fn fill_random(&self, buf: &mut [u8]) -> Result<(), CatError>;

    /// Generate a fresh signing key (P-256 for ES256, 2048-bit RSA for PS256,
    /// a random 32-byte seed for ML-DSA).
    fn generate_signing_key(
        &self,
        alg: SignatureAlgorithm,
    ) -> Result<Box<dyn SigningKeyHandle>, CatError>;

    /// Import a DER PKCS#8 private key, rejecting it unless it is a valid
    /// key for `alg`.
    fn signing_key_from_pkcs8_der(
        &self,
        alg: SignatureAlgorithm,
        der: &[u8],
    ) -> Result<Box<dyn SigningKeyHandle>, CatError>;

    /// Import a DER SubjectPublicKeyInfo, rejecting it unless it is a valid
    /// key for `alg`.
    fn verifying_key_from_spki_der(
        &self,
        alg: SignatureAlgorithm,
        der: &[u8],
    ) -> Result<Box<dyn VerifyingKeyHandle>, CatError>;

    /// Encrypt `plaintext`, returning `ciphertext || tag`.
    ///
    /// The caller guarantees `key` and `nonce` have the lengths reported by
    /// `alg`; implementations must still reject wrong lengths.
    fn aead_seal(
        &self,
        alg: AeadAlgorithm,
        key: &[u8],
        nonce: &[u8],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, CatError>;

    /// Encrypt `plaintext` under a fresh random nonce, returning
    /// `(nonce, ciphertext || tag)`.
    ///
    /// The default draws the nonce from [`Self::fill_random`] and calls
    /// [`Self::aead_seal`]. A FIPS provider should override it so the nonce
    /// is generated inside the module (FIPS 140-3 IG C.H); BoringSSL does.
    fn aead_seal_random_nonce(
        &self,
        alg: AeadAlgorithm,
        key: &[u8],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), CatError> {
        let mut nonce = vec![0u8; alg.nonce_len()];
        self.fill_random(&mut nonce)?;
        let ciphertext = self.aead_seal(alg, key, &nonce, aad, plaintext)?;
        Ok((nonce, ciphertext))
    }

    /// Authenticate and decrypt `ciphertext || tag`.
    ///
    /// Must not release any plaintext unless the tag verifies.
    fn aead_open(
        &self,
        alg: AeadAlgorithm,
        key: &[u8],
        nonce: &[u8],
        aad: &[u8],
        ciphertext_and_tag: &[u8],
    ) -> Result<Vec<u8>, CatError>;
}

impl std::fmt::Debug for dyn CryptoProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("CryptoProvider").field(&self.name()).finish()
    }
}

/// True when `der` is exactly one DER `SEQUENCE` with no trailing bytes.
///
/// OpenSSL-lineage `d2i_*` parsers (BoringSSL, CiscoSSL) stop after the
/// first element and ignore whatever follows; providers built on them call
/// this first so they are as strict as a full DER decoder.
pub fn is_single_der_sequence(der: &[u8]) -> bool {
    let (Some(&0x30), Some(&first)) = (der.first(), der.get(1)) else {
        return false;
    };
    let (len, header) = if first < 0x80 {
        (first as usize, 2)
    } else {
        // Long form: 1..=4 length octets, minimally encoded (DER).
        let n = (first & 0x7f) as usize;
        if !(1..=4).contains(&n) || der.len() < 2 + n || der[2] == 0 {
            return false;
        }
        let len = der[2..2 + n]
            .iter()
            .fold(0usize, |acc, &b| (acc << 8) | b as usize);
        if len < 0x80 {
            return false;
        }
        (len, 2 + n)
    };
    header.checked_add(len) == Some(der.len())
}

static DEFAULT_PROVIDER: OnceLock<&'static dyn CryptoProvider> = OnceLock::new();

/// Install the process-wide default provider.
///
/// Must be called before any cryptographic operation runs. Fails if a
/// default has already been installed or already been resolved by first
/// use, so the backend can never change underneath existing keys.
///
/// With the `fips` feature, also fails unless `provider` is in FIPS mode.
pub fn install_default(provider: &'static dyn CryptoProvider) -> Result<(), CatError> {
    check_policy(provider)?;
    DEFAULT_PROVIDER.set(provider).map_err(|_| {
        CatError::KeyOperationFailed(format!(
            "crypto provider already fixed to '{}'; install_default must run before first use",
            default_provider().name()
        ))
    })
}

/// The process-wide default provider. See the module docs for resolution
/// order.
///
/// # Panics
///
/// With the `fips` feature, panics on first use if the built-in BoringSSL
/// provider is not in FIPS mode (for example, the build was pointed at a
/// non-FIPS BoringSSL library). Call [`require_fips_mode`] at startup to
/// surface that as an error instead.
#[inline]
pub fn default_provider() -> &'static dyn CryptoProvider {
    *DEFAULT_PROVIDER.get_or_init(|| {
        let provider = builtin_provider();
        #[cfg(feature = "fips")]
        assert!(
            provider.fips_mode(),
            "cat-token built with `fips`, but BoringSSL is not in FIPS mode"
        );
        provider
    })
}

/// The provider used when none has been installed: BoringSSL when the
/// `boringssl` feature is on, RustCrypto otherwise.
pub fn builtin_provider() -> &'static dyn CryptoProvider {
    #[cfg(feature = "boringssl")]
    {
        &super::boringssl::BoringSslProvider
    }
    #[cfg(not(feature = "boringssl"))]
    {
        &super::rustcrypto::RustCryptoProvider
    }
}

/// Whether this build enforces FIPS mode (the `fips` feature).
pub const FIPS_ENFORCED: bool = cfg!(feature = "fips");

/// Check that cryptography runs in FIPS mode: the `fips` feature is on and
/// the built-in BoringSSL provider reports FIPS mode.
///
/// Meant for a relay's startup path, so a misbuilt binary fails before
/// serving. Returns an error in builds without the `fips` feature.
pub fn require_fips_mode() -> Result<(), CatError> {
    if !FIPS_ENFORCED {
        return Err(CatError::KeyOperationFailed(
            "cat-token was built without the `fips` feature".to_string(),
        ));
    }
    let provider = builtin_provider();
    if !provider.fips_mode() {
        return Err(CatError::KeyOperationFailed(format!(
            "provider '{}' is not in FIPS mode",
            provider.name()
        )));
    }
    Ok(())
}

/// Refuse `provider` when the build enforces FIPS mode and it is not in it.
/// A no-op without the `fips` feature.
#[inline]
pub(crate) fn check_policy(provider: &dyn CryptoProvider) -> Result<(), CatError> {
    if FIPS_ENFORCED && !provider.fips_mode() {
        return Err(CatError::KeyOperationFailed(format!(
            "provider '{}' is not in FIPS mode; the `fips` feature allows only FIPS-mode providers",
            provider.name()
        )));
    }
    Ok(())
}
