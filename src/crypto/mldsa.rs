// SPDX-FileCopyrightText: Copyright (c) 2022 Quicr
// SPDX-License-Identifier: BSD-2-Clause

//! ML-DSA (FIPS 204) post-quantum token signatures.
//!
//! Compiled with the `pqc` feature. Two parameter sets are supported,
//! both in pure mode with an empty context string (RFC 9964):
//!
//! | Type | COSE alg | NIST category | Public key | Signature |
//! |---|---:|---:|---:|---:|
//! | [`MlDsa65Algorithm`] | [`ALG_ML_DSA_65`] (-49) | 3 | 1952 B | 3309 B |
//! | [`MlDsa87Algorithm`] | [`ALG_ML_DSA_87`] (-50) | 5 | 2592 B | 4627 B |
//!
//! ML-DSA-87 is the parameter set NSA CNSA 2.0 requires for National
//! Security Systems; ML-DSA-65 is the general-purpose default. Either runs
//! on any [`CryptoProvider`] that implements the matching
//! [`SignatureAlgorithm`] variant.
//!
//! ML-DSA is not in the CTA-5007-B / CAT-4-MOQT algorithm set: relays only
//! accept it when they are handed an ML-DSA key, and should pin it with an
//! `AdmissionPolicy` allow-list like any other algorithm.
//!
//! # Key encodings
//!
//! Keys use the RFC 9881 X.509 / PKCS#8 encodings, and exactly one byte
//! string is accepted for each, so every provider parses identically:
//!
//! - public key: `SubjectPublicKeyInfo` with OID `id-ml-dsa-65`
//!   (2.16.840.1.101.3.4.3.18) or `id-ml-dsa-87` (…3.19), absent
//!   parameters;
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
/// COSE algorithm ID for ML-DSA-87 (RFC 9964 registration).
pub const ALG_ML_DSA_87: i64 = -50;

/// ML-DSA private key seed length in bytes, for every parameter set
/// (FIPS 204 Algorithm 1).
pub const ML_DSA_SEED_BYTES: usize = 32;

/// An ML-DSA parameter set (FIPS 204 Table 1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum MlDsaParameterSet {
    /// ML-DSA-65, NIST security category 3.
    MlDsa65,
    /// ML-DSA-87, NIST security category 5 (CNSA 2.0).
    MlDsa87,
}

impl MlDsaParameterSet {
    /// The parameter set behind `alg`, or `None` for a non-ML-DSA algorithm.
    pub const fn from_signature_algorithm(alg: SignatureAlgorithm) -> Option<Self> {
        match alg {
            SignatureAlgorithm::MlDsa65 => Some(Self::MlDsa65),
            SignatureAlgorithm::MlDsa87 => Some(Self::MlDsa87),
            _ => None,
        }
    }

    /// The matching provider algorithm.
    pub const fn signature_algorithm(self) -> SignatureAlgorithm {
        match self {
            Self::MlDsa65 => SignatureAlgorithm::MlDsa65,
            Self::MlDsa87 => SignatureAlgorithm::MlDsa87,
        }
    }

    /// The COSE algorithm identifier (RFC 9964).
    pub const fn cose_id(self) -> i64 {
        match self {
            Self::MlDsa65 => ALG_ML_DSA_65,
            Self::MlDsa87 => ALG_ML_DSA_87,
        }
    }

    /// Display name, e.g. `"ML-DSA-65"`.
    pub const fn name(self) -> &'static str {
        match self {
            Self::MlDsa65 => "ML-DSA-65",
            Self::MlDsa87 => "ML-DSA-87",
        }
    }

    /// Encoded public key length in bytes (FIPS 204 Table 2).
    pub const fn public_key_len(self) -> usize {
        match self {
            Self::MlDsa65 => 1952,
            Self::MlDsa87 => 2592,
        }
    }

    /// Signature length in bytes (FIPS 204 Table 2).
    pub const fn signature_len(self) -> usize {
        match self {
            Self::MlDsa65 => 3309,
            Self::MlDsa87 => 4627,
        }
    }

    pub(crate) fn spki_prefix(self) -> &'static [u8; 22] {
        match self {
            Self::MlDsa65 => &SPKI_PREFIX_65,
            Self::MlDsa87 => &SPKI_PREFIX_87,
        }
    }

    fn pkcs8_prefix(self) -> &'static [u8; 22] {
        match self {
            Self::MlDsa65 => &PKCS8_SEED_PREFIX_65,
            Self::MlDsa87 => &PKCS8_SEED_PREFIX_87,
        }
    }
}

/// DER `SubjectPublicKeyInfo` header for ML-DSA-65: SEQUENCE (1970) {
/// AlgorithmIdentifier { id-ml-dsa-65 }, BIT STRING (1953, 0 unused) }.
const SPKI_PREFIX_65: [u8; 22] = [
    0x30, 0x82, 0x07, 0xb2, // SEQUENCE, 1970 bytes
    0x30, 0x0b, // AlgorithmIdentifier
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12, // id-ml-dsa-65
    0x03, 0x82, 0x07, 0xa1, 0x00, // BIT STRING, 1953 bytes, 0 unused bits
];

/// DER `SubjectPublicKeyInfo` header for ML-DSA-87: SEQUENCE (2610) {
/// AlgorithmIdentifier { id-ml-dsa-87 }, BIT STRING (2593, 0 unused) }.
const SPKI_PREFIX_87: [u8; 22] = [
    0x30, 0x82, 0x0a, 0x32, // SEQUENCE, 2610 bytes
    0x30, 0x0b, // AlgorithmIdentifier
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13, // id-ml-dsa-87
    0x03, 0x82, 0x0a, 0x21, 0x00, // BIT STRING, 2593 bytes, 0 unused bits
];

/// DER PKCS#8 v1 header for an ML-DSA-65 seed: SEQUENCE (52) { INTEGER 0,
/// AlgorithmIdentifier { id-ml-dsa-65 }, OCTET STRING (34) { [0] (32) } }.
const PKCS8_SEED_PREFIX_65: [u8; 22] = [
    0x30, 0x34, // SEQUENCE, 52 bytes
    0x02, 0x01, 0x00, // version v1
    0x30, 0x0b, // AlgorithmIdentifier
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12, // id-ml-dsa-65
    0x04, 0x22, // privateKey OCTET STRING, 34 bytes
    0x80, 0x20, // seed [0] IMPLICIT OCTET STRING, 32 bytes
];

/// As [`PKCS8_SEED_PREFIX_65`], with `id-ml-dsa-87`.
const PKCS8_SEED_PREFIX_87: [u8; 22] = [
    0x30, 0x34, // SEQUENCE, 52 bytes
    0x02, 0x01, 0x00, // version v1
    0x30, 0x0b, // AlgorithmIdentifier
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13, // id-ml-dsa-87
    0x04, 0x22, // privateKey OCTET STRING, 34 bytes
    0x80, 0x20, // seed [0] IMPLICIT OCTET STRING, 32 bytes
];

/// The raw public key inside an ML-DSA SPKI, or `None` unless `der` is
/// exactly the canonical encoding for `set`.
pub fn public_key_from_spki(set: MlDsaParameterSet, der: &[u8]) -> Option<&[u8]> {
    let raw = der.strip_prefix(set.spki_prefix())?;
    (raw.len() == set.public_key_len()).then_some(raw)
}

/// Encode a raw ML-DSA public key as DER `SubjectPublicKeyInfo`, or `None`
/// if `public_key` is not [`MlDsaParameterSet::public_key_len`] bytes.
pub fn spki(set: MlDsaParameterSet, public_key: &[u8]) -> Option<Vec<u8>> {
    if public_key.len() != set.public_key_len() {
        return None;
    }
    Some([set.spki_prefix().as_slice(), public_key].concat())
}

/// The 32-byte seed inside an ML-DSA PKCS#8 key, or `None` unless `der` is
/// exactly the canonical seed-only encoding for `set`.
pub fn seed_from_pkcs8(
    set: MlDsaParameterSet,
    der: &[u8],
) -> Option<Zeroizing<[u8; ML_DSA_SEED_BYTES]>> {
    let seed: &[u8; ML_DSA_SEED_BYTES] = der.strip_prefix(set.pkcs8_prefix())?.try_into().ok()?;
    Some(Zeroizing::new(*seed))
}

/// Encode an ML-DSA seed as DER PKCS#8 (seed-only form).
pub fn pkcs8(set: MlDsaParameterSet, seed: &[u8; ML_DSA_SEED_BYTES]) -> Zeroizing<Vec<u8>> {
    let prefix = set.pkcs8_prefix();
    let mut der = Zeroizing::new(Vec::with_capacity(prefix.len() + ML_DSA_SEED_BYTES));
    der.extend_from_slice(prefix);
    der.extend_from_slice(seed);
    der
}

/// Shared policy layer behind [`MlDsa65Algorithm`] and [`MlDsa87Algorithm`].
struct MlDsaKey {
    set: MlDsaParameterSet,
    signer: Option<Box<dyn SigningKeyHandle>>,
    verifier: Box<dyn VerifyingKeyHandle>,
    public_key: Box<[u8]>,
    provider: &'static dyn CryptoProvider,
}

impl MlDsaKey {
    fn generate(
        set: MlDsaParameterSet,
        provider: &'static dyn CryptoProvider,
    ) -> Result<Self, CatError> {
        super::provider::check_policy(provider)?;
        Self::from_signer(
            set,
            provider,
            provider.generate_signing_key(set.signature_algorithm())?,
        )
    }

    fn from_public_key_bytes(set: MlDsaParameterSet, public_key: &[u8]) -> Result<Self, CatError> {
        let der = spki(set, public_key).ok_or_else(|| {
            CatError::KeyOperationFailed(format!(
                "{} public key must be {} bytes, got {}",
                set.name(),
                set.public_key_len(),
                public_key.len()
            ))
        })?;
        Self::from_public_key_der(set, &der, default_provider())
    }

    fn from_public_key_der(
        set: MlDsaParameterSet,
        der: &[u8],
        provider: &'static dyn CryptoProvider,
    ) -> Result<Self, CatError> {
        // Policy first: only the canonical encoding reaches a backend.
        let public_key = public_key_from_spki(set, der).ok_or_else(|| {
            CatError::KeyOperationFailed(format!("invalid {} public key", set.name()))
        })?;
        super::provider::check_policy(provider)?;
        let verifier = provider.verifying_key_from_spki_der(set.signature_algorithm(), der)?;
        require_algorithm(verifier.algorithm(), set.signature_algorithm())?;
        Ok(Self {
            set,
            signer: None,
            verifier,
            public_key: public_key.into(),
            provider,
        })
    }

    fn from_private_key_der(
        set: MlDsaParameterSet,
        der: &[u8],
        provider: &'static dyn CryptoProvider,
    ) -> Result<Self, CatError> {
        super::provider::check_policy(provider)?;
        Self::from_signer(
            set,
            provider,
            provider.signing_key_from_pkcs8_der(set.signature_algorithm(), der)?,
        )
    }

    fn from_signer(
        set: MlDsaParameterSet,
        provider: &'static dyn CryptoProvider,
        signer: Box<dyn SigningKeyHandle>,
    ) -> Result<Self, CatError> {
        require_algorithm(signer.algorithm(), set.signature_algorithm())?;
        let spki = signer.public_key_spki_der()?;
        let mut key = Self::from_public_key_der(set, &spki, provider)?;
        key.signer = Some(signer);
        Ok(key)
    }

    fn sign(&self, data: &[u8]) -> Result<Vec<u8>, CatError> {
        let signer = self
            .signer
            .as_ref()
            .ok_or_else(|| CatError::KeyOperationFailed("No signing key available".to_string()))?;
        let sig = signer.sign(data)?;
        if sig.len() != self.set.signature_len() {
            return Err(CatError::KeyOperationFailed(format!(
                "provider '{}' produced a {}-byte {} signature",
                self.provider.name(),
                sig.len(),
                self.set.name()
            )));
        }
        Ok(sig)
    }

    fn verify(&self, data: &[u8], signature: &[u8]) -> Result<(), CatError> {
        if signature.len() != self.set.signature_len() {
            return Err(CatError::SignatureVerificationFailed);
        }
        self.verifier.verify(data, signature)
    }

    fn public_key_der(&self) -> Vec<u8> {
        [self.set.spki_prefix().as_slice(), &self.public_key].concat()
    }
}

macro_rules! ml_dsa_algorithm {
    ($ty:ident, $set:expr, $name:literal, $alg:ident) => {
        #[doc = concat!($name, " signer/verifier (COSE alg [`", stringify!($alg), "`]).")]
        ///
        /// Keys live in [`CryptoProvider`] handles, parsed once at
        /// construction; see [`super::Es256Algorithm`] for the zeroization
        /// contract. Signature and key lengths are enforced here, for every
        /// provider.
        pub struct $ty(MlDsaKey);

        impl zeroize::ZeroizeOnDrop for $ty {}

        impl $ty {
            /// The parameter set this type implements.
            pub const PARAMETER_SET: MlDsaParameterSet = $set;

            #[doc = concat!("Generate a fresh random ", $name, " key pair.")]
            pub fn new_with_key_pair() -> Result<Self, CatError> {
                Self::generate_with_provider(default_provider())
            }

            #[doc = concat!("Generate a fresh random ", $name, " key pair inside `provider`.")]
            pub fn generate_with_provider(
                provider: &'static dyn CryptoProvider,
            ) -> Result<Self, CatError> {
                MlDsaKey::generate($set, provider).map(Self)
            }

            /// Build a verify-only algorithm from a raw public key (the COSE
            /// AKP `pub` parameter, RFC 9964).
            pub fn from_public_key_bytes(public_key: &[u8]) -> Result<Self, CatError> {
                MlDsaKey::from_public_key_bytes($set, public_key).map(Self)
            }

            /// Build a verify-only algorithm from a PEM-encoded SPKI public key.
            pub fn from_public_key_pem(pem: &str) -> Result<Self, CatError> {
                Self::from_public_key_der(decode_public_pem(pem)?.as_bytes())
            }

            /// Build a verify-only algorithm from a DER-encoded SPKI public key.
            pub fn from_public_key_der(der: &[u8]) -> Result<Self, CatError> {
                Self::from_public_key_der_with_provider(der, default_provider())
            }

            /// Build a verify-only algorithm from a DER SPKI public key,
            /// bound to `provider`.
            pub fn from_public_key_der_with_provider(
                der: &[u8],
                provider: &'static dyn CryptoProvider,
            ) -> Result<Self, CatError> {
                MlDsaKey::from_public_key_der($set, der, provider).map(Self)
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
                MlDsaKey::from_private_key_der($set, der, provider).map(Self)
            }

            /// The raw public key (the COSE AKP `pub` parameter).
            pub fn public_key_bytes(&self) -> &[u8] {
                &self.0.public_key
            }

            /// The public key as DER `SubjectPublicKeyInfo`.
            pub fn public_key_der(&self) -> Vec<u8> {
                self.0.public_key_der()
            }

            /// Name of the provider this key is bound to.
            pub fn provider_name(&self) -> &'static str {
                self.0.provider.name()
            }
        }

        impl CryptographicAlgorithm for $ty {
            fn sign(&self, data: &[u8]) -> Result<Vec<u8>, CatError> {
                self.0.sign(data)
            }

            fn verify(&self, data: &[u8], signature: &[u8]) -> Result<(), CatError> {
                self.0.verify(data, signature)
            }

            fn algorithm_id(&self) -> i64 {
                $alg
            }
        }
    };
}

ml_dsa_algorithm!(
    MlDsa65Algorithm,
    MlDsaParameterSet::MlDsa65,
    "ML-DSA-65",
    ALG_ML_DSA_65
);
ml_dsa_algorithm!(
    MlDsa87Algorithm,
    MlDsaParameterSet::MlDsa87,
    "ML-DSA-87",
    ALG_ML_DSA_87
);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::provider::is_single_der_sequence;

    const SETS: [MlDsaParameterSet; 2] = [MlDsaParameterSet::MlDsa65, MlDsaParameterSet::MlDsa87];

    #[test]
    fn spki_round_trip_and_strictness() {
        for set in SETS {
            let pk = vec![7u8; set.public_key_len()];
            let der = spki(set, &pk).unwrap();
            assert_eq!(der.len(), 22 + set.public_key_len());
            assert!(is_single_der_sequence(&der), "{set:?}");
            assert_eq!(public_key_from_spki(set, &der), Some(pk.as_slice()));
            assert!(spki(set, &pk[1..]).is_none());

            let mut trailing = der.clone();
            trailing.push(0);
            assert!(public_key_from_spki(set, &trailing).is_none());
            assert!(public_key_from_spki(set, &der[..der.len() - 1]).is_none());

            // The other parameter set's OID never parses as this one.
            for other in SETS.into_iter().filter(|o| *o != set) {
                assert!(public_key_from_spki(other, &der).is_none());
            }
        }
    }

    #[test]
    fn pkcs8_round_trip_and_strictness() {
        for set in SETS {
            let seed = [9u8; ML_DSA_SEED_BYTES];
            let der = pkcs8(set, &seed);
            assert_eq!(der.len(), 54);
            assert!(is_single_der_sequence(&der));
            assert_eq!(*seed_from_pkcs8(set, &der).unwrap(), seed);

            let mut trailing = der.to_vec();
            trailing.push(0);
            assert!(seed_from_pkcs8(set, &trailing).is_none());
            // PKCS#8 v2 (OneAsymmetricKey with version 1) is not the seed form.
            let mut v2 = der.to_vec();
            v2[4] = 0x01;
            assert!(seed_from_pkcs8(set, &v2).is_none());
            // `expandedKey` (bare OCTET STRING) instead of `seed [0]`.
            let mut expanded = der.to_vec();
            expanded[20] = 0x04;
            assert!(seed_from_pkcs8(set, &expanded).is_none());
            for other in SETS.into_iter().filter(|o| *o != set) {
                assert!(seed_from_pkcs8(other, &der).is_none());
            }
        }
    }

    #[test]
    fn parameter_set_mapping_is_consistent() {
        for set in SETS {
            assert_eq!(
                MlDsaParameterSet::from_signature_algorithm(set.signature_algorithm()),
                Some(set)
            );
            assert_eq!(set.signature_algorithm().cose_id(), set.cose_id());
        }
        assert_eq!(
            MlDsaParameterSet::from_signature_algorithm(SignatureAlgorithm::Es256),
            None
        );
    }
}
