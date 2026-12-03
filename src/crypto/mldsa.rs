// SPDX-FileCopyrightText: Copyright (c) 2022 Quicr
// SPDX-License-Identifier: BSD-2-Clause

//! ML-DSA-65 (FIPS 204) post-quantum token signatures.
//!
//! Compiled with the `pqc` feature. [`MlDsa65Algorithm`] signs CWTs with
//! COSE algorithm [`ALG_ML_DSA_65`] (RFC 9964), pure mode with an empty
//! context string, on any [`CryptoProvider`] that implements
//! [`SignatureAlgorithm::MlDsa65`].
//!
//! ML-DSA is not in the CTA-5007-B / CAT-4-MOQT algorithm set: relays only
//! accept it when they are handed an `MlDsa65Algorithm` key, and should pin
//! it with an `AdmissionPolicy` allow-list like any other algorithm.
//!
//! # Key encodings
//!
//! Keys use the RFC 9881 X.509 / PKCS#8 encodings, and exactly one byte
//! string is accepted for each, so every provider parses identically:
//!
//! - public key: `SubjectPublicKeyInfo` with OID `id-ml-dsa-65`
//!   (2.16.840.1.101.3.4.3.18), absent parameters, 1952-byte key;
//! - private key: PKCS#8 v1 `OneAsymmetricKey` holding the 32-byte
//!   `seed [0]` form. The `expandedKey` and `both` forms are rejected:
//!   the seed is the RFC 9881 recommended format and the only one that
//!   cannot encode an inconsistent key.

use super::provider::{
    CryptoProvider, SignatureAlgorithm, SigningKeyHandle, VerifyingKeyHandle, default_provider,
};
use super::{CryptographicAlgorithm, decode_private_pem, decode_public_pem, require_algorithm};
use crate::CatError;
use zeroize::Zeroizing;

/// COSE algorithm ID for ML-DSA-65 (RFC 9964 registration).
pub const ALG_ML_DSA_65: i64 = -49;

/// ML-DSA-65 encoded public key length in bytes (FIPS 204 Table 2).
pub const ML_DSA_65_PUBLIC_KEY_BYTES: usize = 1952;
/// ML-DSA-65 signature length in bytes (FIPS 204 Table 2).
pub const ML_DSA_65_SIGNATURE_BYTES: usize = 3309;
/// ML-DSA private key seed length in bytes (FIPS 204 Algorithm 1).
pub const ML_DSA_SEED_BYTES: usize = 32;

/// DER `SubjectPublicKeyInfo` header for ML-DSA-65: SEQUENCE (1970) {
/// AlgorithmIdentifier { id-ml-dsa-65 }, BIT STRING (1953, 0 unused) }.
const SPKI_PREFIX: [u8; 22] = [
    0x30, 0x82, 0x07, 0xb2, // SEQUENCE, 1970 bytes
    0x30, 0x0b, // AlgorithmIdentifier
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12, // id-ml-dsa-65
    0x03, 0x82, 0x07, 0xa1, 0x00, // BIT STRING, 1953 bytes, 0 unused bits
];

/// DER PKCS#8 v1 header for an ML-DSA-65 seed: SEQUENCE (52) { INTEGER 0,
/// AlgorithmIdentifier { id-ml-dsa-65 }, OCTET STRING (34) { [0] (32) } }.
const PKCS8_SEED_PREFIX: [u8; 22] = [
    0x30, 0x34, // SEQUENCE, 52 bytes
    0x02, 0x01, 0x00, // version v1
    0x30, 0x0b, // AlgorithmIdentifier
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12, // id-ml-dsa-65
    0x04, 0x22, // privateKey OCTET STRING, 34 bytes
    0x80, 0x20, // seed [0] IMPLICIT OCTET STRING, 32 bytes
];

/// The raw 1952-byte public key inside an ML-DSA-65 SPKI, or `None` unless
/// `der` is exactly the canonical encoding.
pub fn ml_dsa_65_public_key_from_spki(der: &[u8]) -> Option<&[u8; ML_DSA_65_PUBLIC_KEY_BYTES]> {
    der.strip_prefix(&SPKI_PREFIX)?.try_into().ok()
}

/// Encode a raw ML-DSA-65 public key as DER `SubjectPublicKeyInfo`.
pub fn ml_dsa_65_spki(public_key: &[u8; ML_DSA_65_PUBLIC_KEY_BYTES]) -> Vec<u8> {
    let mut der = Vec::with_capacity(SPKI_PREFIX.len() + ML_DSA_65_PUBLIC_KEY_BYTES);
    der.extend_from_slice(&SPKI_PREFIX);
    der.extend_from_slice(public_key);
    der
}

/// The 32-byte seed inside an ML-DSA-65 PKCS#8 key, or `None` unless `der`
/// is exactly the canonical seed-only encoding.
pub fn ml_dsa_65_seed_from_pkcs8(der: &[u8]) -> Option<Zeroizing<[u8; ML_DSA_SEED_BYTES]>> {
    let seed: &[u8; ML_DSA_SEED_BYTES] = der.strip_prefix(&PKCS8_SEED_PREFIX)?.try_into().ok()?;
    Some(Zeroizing::new(*seed))
}

/// Encode an ML-DSA-65 seed as DER PKCS#8 (seed-only form).
pub fn ml_dsa_65_pkcs8(seed: &[u8; ML_DSA_SEED_BYTES]) -> Zeroizing<Vec<u8>> {
    let mut der = Zeroizing::new(Vec::with_capacity(
        PKCS8_SEED_PREFIX.len() + ML_DSA_SEED_BYTES,
    ));
    der.extend_from_slice(&PKCS8_SEED_PREFIX);
    der.extend_from_slice(seed);
    der
}

/// ML-DSA-65 signer/verifier (COSE alg [`ALG_ML_DSA_65`]).
///
/// Keys live in [`CryptoProvider`] handles, parsed once at construction;
/// see [`super::Es256Algorithm`] for the zeroization contract. Signature
/// and key lengths are enforced here, for every provider.
pub struct MlDsa65Algorithm {
    signer: Option<Box<dyn SigningKeyHandle>>,
    verifier: Box<dyn VerifyingKeyHandle>,
    public_key: Box<[u8; ML_DSA_65_PUBLIC_KEY_BYTES]>,
    provider: &'static dyn CryptoProvider,
}

impl zeroize::ZeroizeOnDrop for MlDsa65Algorithm {}

impl MlDsa65Algorithm {
    /// Generate a fresh random ML-DSA-65 key pair.
    pub fn new_with_key_pair() -> Result<Self, CatError> {
        Self::generate_with_provider(default_provider())
    }

    /// Generate a fresh random ML-DSA-65 key pair inside `provider`.
    pub fn generate_with_provider(provider: &'static dyn CryptoProvider) -> Result<Self, CatError> {
        Self::from_signer(
            provider,
            provider.generate_signing_key(SignatureAlgorithm::MlDsa65)?,
        )
    }

    /// Build a verify-only algorithm from a raw 1952-byte public key (the
    /// COSE AKP `pub` parameter, RFC 9964).
    pub fn from_public_key_bytes(public_key: &[u8]) -> Result<Self, CatError> {
        let raw: &[u8; ML_DSA_65_PUBLIC_KEY_BYTES] = public_key.try_into().map_err(|_| {
            CatError::KeyOperationFailed(format!(
                "ML-DSA-65 public key must be {ML_DSA_65_PUBLIC_KEY_BYTES} bytes, got {}",
                public_key.len()
            ))
        })?;
        Self::from_public_key_der(&ml_dsa_65_spki(raw))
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
        // Policy first: only the canonical encoding reaches a backend.
        let public_key = ml_dsa_65_public_key_from_spki(der).ok_or_else(|| {
            CatError::KeyOperationFailed("invalid ML-DSA-65 public key".to_string())
        })?;
        let verifier = provider.verifying_key_from_spki_der(SignatureAlgorithm::MlDsa65, der)?;
        require_algorithm(verifier.algorithm(), SignatureAlgorithm::MlDsa65)?;
        Ok(Self {
            signer: None,
            verifier,
            public_key: Box::new(*public_key),
            provider,
        })
    }

    /// Load a PEM-encoded PKCS#8 (seed form) private key.
    pub fn from_private_key_pem(pem: &str) -> Result<Self, CatError> {
        Self::from_private_key_der(decode_private_pem(pem)?.as_bytes())
    }

    /// Load a DER-encoded PKCS#8 (seed form) private key.
    pub fn from_private_key_der(der: &[u8]) -> Result<Self, CatError> {
        Self::from_private_key_der_with_provider(der, default_provider())
    }

    /// Load a DER PKCS#8 (seed form) private key into `provider`.
    pub fn from_private_key_der_with_provider(
        der: &[u8],
        provider: &'static dyn CryptoProvider,
    ) -> Result<Self, CatError> {
        Self::from_signer(
            provider,
            provider.signing_key_from_pkcs8_der(SignatureAlgorithm::MlDsa65, der)?,
        )
    }

    fn from_signer(
        provider: &'static dyn CryptoProvider,
        signer: Box<dyn SigningKeyHandle>,
    ) -> Result<Self, CatError> {
        require_algorithm(signer.algorithm(), SignatureAlgorithm::MlDsa65)?;
        let spki = signer.public_key_spki_der()?;
        let mut alg = Self::from_public_key_der_with_provider(&spki, provider)?;
        alg.signer = Some(signer);
        Ok(alg)
    }

    /// The raw 1952-byte public key (the COSE AKP `pub` parameter).
    pub fn public_key_bytes(&self) -> &[u8; ML_DSA_65_PUBLIC_KEY_BYTES] {
        &self.public_key
    }

    /// The public key as DER `SubjectPublicKeyInfo`.
    pub fn public_key_der(&self) -> Vec<u8> {
        ml_dsa_65_spki(&self.public_key)
    }

    /// Name of the provider this key is bound to.
    pub fn provider_name(&self) -> &'static str {
        self.provider.name()
    }
}

impl CryptographicAlgorithm for MlDsa65Algorithm {
    fn sign(&self, data: &[u8]) -> Result<Vec<u8>, CatError> {
        let signer = self
            .signer
            .as_ref()
            .ok_or_else(|| CatError::KeyOperationFailed("No signing key available".to_string()))?;
        let sig = signer.sign(data)?;
        if sig.len() != ML_DSA_65_SIGNATURE_BYTES {
            return Err(CatError::KeyOperationFailed(format!(
                "provider '{}' produced a {}-byte ML-DSA-65 signature",
                self.provider.name(),
                sig.len()
            )));
        }
        Ok(sig)
    }

    fn verify(&self, data: &[u8], signature: &[u8]) -> Result<(), CatError> {
        if signature.len() != ML_DSA_65_SIGNATURE_BYTES {
            return Err(CatError::SignatureVerificationFailed);
        }
        self.verifier.verify(data, signature)
    }

    fn algorithm_id(&self) -> i64 {
        ALG_ML_DSA_65
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spki_round_trip_and_strictness() {
        let pk = [7u8; ML_DSA_65_PUBLIC_KEY_BYTES];
        let der = ml_dsa_65_spki(&pk);
        assert_eq!(der.len(), 1974);
        assert!(super::super::provider::is_single_der_sequence(&der));
        assert_eq!(ml_dsa_65_public_key_from_spki(&der), Some(&pk));

        let mut trailing = der.clone();
        trailing.push(0);
        assert!(ml_dsa_65_public_key_from_spki(&trailing).is_none());
        assert!(ml_dsa_65_public_key_from_spki(&der[..der.len() - 1]).is_none());

        // ML-DSA-44 OID (…3.17) with an ML-DSA-65-sized key.
        let mut wrong_oid = der;
        wrong_oid[16] = 0x11;
        assert!(ml_dsa_65_public_key_from_spki(&wrong_oid).is_none());
    }

    #[test]
    fn pkcs8_round_trip_and_strictness() {
        let seed = [9u8; ML_DSA_SEED_BYTES];
        let der = ml_dsa_65_pkcs8(&seed);
        assert_eq!(der.len(), 54);
        assert!(super::super::provider::is_single_der_sequence(&der));
        assert_eq!(*ml_dsa_65_seed_from_pkcs8(&der).unwrap(), seed);

        let mut trailing = der.to_vec();
        trailing.push(0);
        assert!(ml_dsa_65_seed_from_pkcs8(&trailing).is_none());
        // PKCS#8 v2 (OneAsymmetricKey with version 1) is not the seed form.
        let mut v2 = der.to_vec();
        v2[4] = 0x01;
        assert!(ml_dsa_65_seed_from_pkcs8(&v2).is_none());
        // `expandedKey` (bare OCTET STRING) instead of `seed [0]`.
        let mut expanded = der.to_vec();
        expanded[20] = 0x04;
        assert!(ml_dsa_65_seed_from_pkcs8(&expanded).is_none());
    }
}
