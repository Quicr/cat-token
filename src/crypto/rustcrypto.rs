// SPDX-FileCopyrightText: Copyright (c) 2022 Quicr
// SPDX-License-Identifier: BSD-2-Clause

//! Pure-Rust [`CryptoProvider`] built on the RustCrypto crates.

use super::provider::{
    AeadAlgorithm, CryptoProvider, SignatureAlgorithm, SigningKeyHandle, VerifyingKeyHandle,
};
use crate::CatError;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes128Gcm, Aes256Gcm, Nonce};
use hmac::{Hmac, Mac};
use p256::ecdsa::{
    Signature as EcSignature, SigningKey as EcSigningKey, VerifyingKey as EcVerifyingKey,
};
use p256::elliptic_curve::rand_core::{OsRng, RngCore};
use p256::pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePublicKey};
use rsa::pss::{
    Signature as PssSignature, SigningKey as PssSigningKey, VerifyingKey as PssVerifyingKey,
};
use rsa::signature::{RandomizedSigner, SignatureEncoding, Signer, Verifier};
use rsa::{RsaPrivateKey, RsaPublicKey};
use sha2::{Digest, Sha256, Sha512_256};

/// Pure-Rust provider: `p256`, `rsa`, `sha2`, `hmac`, `aes-gcm`, and the
/// operating-system CSPRNG via `getrandom`.
#[derive(Debug, Clone, Copy, Default)]
pub struct RustCryptoProvider;

/// Shared instance, for APIs that take `&'static dyn CryptoProvider`.
pub static RUST_CRYPTO: RustCryptoProvider = RustCryptoProvider;

fn key_err(context: &str) -> CatError {
    CatError::KeyOperationFailed(context.to_string())
}

impl CryptoProvider for RustCryptoProvider {
    fn name(&self) -> &'static str {
        "rustcrypto"
    }

    #[inline]
    fn sha256(&self, data: &[u8]) -> [u8; 32] {
        Sha256::digest(data).into()
    }

    #[inline]
    fn sha512_256(&self, data: &[u8]) -> [u8; 32] {
        Sha512_256::digest(data).into()
    }

    fn hmac_sha256(&self, key: &[u8], data: &[u8]) -> Result<[u8; 32], CatError> {
        let mut mac =
            <Hmac<Sha256> as Mac>::new_from_slice(key).map_err(|_| key_err("invalid HMAC key"))?;
        mac.update(data);
        Ok(mac.finalize().into_bytes().into())
    }

    fn fill_random(&self, buf: &mut [u8]) -> Result<(), CatError> {
        OsRng
            .try_fill_bytes(buf)
            .map_err(|_| key_err("operating-system RNG failed"))
    }

    fn generate_signing_key(
        &self,
        alg: SignatureAlgorithm,
    ) -> Result<Box<dyn SigningKeyHandle>, CatError> {
        match alg {
            SignatureAlgorithm::Es256 => {
                Ok(Box::new(Es256Signer::new(EcSigningKey::random(&mut OsRng))))
            }
            SignatureAlgorithm::Ps256 => {
                let key = RsaPrivateKey::new(&mut OsRng, 2048)
                    .map_err(|_| key_err("RSA key generation failed"))?;
                Ok(Box::new(Ps256Signer::new(key)))
            }
            #[cfg(feature = "pqc")]
            SignatureAlgorithm::MlDsa65 => pqc::generate(self, MlDsaParameterSet::MlDsa65),
            #[cfg(feature = "pqc")]
            SignatureAlgorithm::MlDsa87 => pqc::generate(self, MlDsaParameterSet::MlDsa87),
        }
    }

    fn signing_key_from_pkcs8_der(
        &self,
        alg: SignatureAlgorithm,
        der: &[u8],
    ) -> Result<Box<dyn SigningKeyHandle>, CatError> {
        match alg {
            SignatureAlgorithm::Es256 => {
                let key = EcSigningKey::from_pkcs8_der(der)
                    .map_err(|_| key_err("invalid ES256 PKCS#8 private key"))?;
                Ok(Box::new(Es256Signer::new(key)))
            }
            SignatureAlgorithm::Ps256 => {
                let key = RsaPrivateKey::from_pkcs8_der(der)
                    .map_err(|_| key_err("invalid PS256 PKCS#8 private key"))?;
                key.validate()
                    .map_err(|_| key_err("inconsistent RSA private key"))?;
                Ok(Box::new(Ps256Signer::new(key)))
            }
            #[cfg(feature = "pqc")]
            SignatureAlgorithm::MlDsa65 => pqc::signer_from_pkcs8(MlDsaParameterSet::MlDsa65, der),
            #[cfg(feature = "pqc")]
            SignatureAlgorithm::MlDsa87 => pqc::signer_from_pkcs8(MlDsaParameterSet::MlDsa87, der),
        }
    }

    fn verifying_key_from_spki_der(
        &self,
        alg: SignatureAlgorithm,
        der: &[u8],
    ) -> Result<Box<dyn VerifyingKeyHandle>, CatError> {
        match alg {
            SignatureAlgorithm::Es256 => {
                // Decoding enforces the id-ecPublicKey / prime256v1 OIDs and
                // that the point is on the curve and not the identity.
                let key = EcVerifyingKey::from_public_key_der(der)
                    .map_err(|_| key_err("invalid ES256 public key"))?;
                Ok(Box::new(Es256Verifier(key)))
            }
            SignatureAlgorithm::Ps256 => {
                let key = RsaPublicKey::from_public_key_der(der)
                    .map_err(|_| key_err("invalid PS256 public key"))?;
                Ok(Box::new(Ps256Verifier {
                    key: PssVerifyingKey::<Sha256>::new(key.clone()),
                    public: key,
                }))
            }
            #[cfg(feature = "pqc")]
            SignatureAlgorithm::MlDsa65 => pqc::verifier_from_spki(MlDsaParameterSet::MlDsa65, der),
            #[cfg(feature = "pqc")]
            SignatureAlgorithm::MlDsa87 => pqc::verifier_from_spki(MlDsaParameterSet::MlDsa87, der),
        }
    }

    fn aead_seal(
        &self,
        alg: AeadAlgorithm,
        key: &[u8],
        nonce: &[u8],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, CatError> {
        check_aead_lengths(alg, key, nonce)?;
        let nonce = Nonce::from_slice(nonce);
        let payload = Payload {
            msg: plaintext,
            aad,
        };
        let out = match alg {
            AeadAlgorithm::Aes128Gcm => Aes128Gcm::new_from_slice(key)
                .map_err(|_| key_err("invalid AEAD key"))?
                .encrypt(nonce, payload),
            AeadAlgorithm::Aes256Gcm => Aes256Gcm::new_from_slice(key)
                .map_err(|_| key_err("invalid AEAD key"))?
                .encrypt(nonce, payload),
        };
        out.map_err(|_| key_err("AEAD seal failed"))
    }

    fn aead_open(
        &self,
        alg: AeadAlgorithm,
        key: &[u8],
        nonce: &[u8],
        aad: &[u8],
        ciphertext_and_tag: &[u8],
    ) -> Result<Vec<u8>, CatError> {
        check_aead_lengths(alg, key, nonce)?;
        let nonce = Nonce::from_slice(nonce);
        let payload = Payload {
            msg: ciphertext_and_tag,
            aad,
        };
        let out = match alg {
            AeadAlgorithm::Aes128Gcm => Aes128Gcm::new_from_slice(key)
                .map_err(|_| key_err("invalid AEAD key"))?
                .decrypt(nonce, payload),
            AeadAlgorithm::Aes256Gcm => Aes256Gcm::new_from_slice(key)
                .map_err(|_| key_err("invalid AEAD key"))?
                .decrypt(nonce, payload),
        };
        out.map_err(|_| key_err("AEAD authentication failed"))
    }
}

/// Shared by every provider: reject wrong key/nonce lengths before touching
/// the backend so a short nonce can never reach a library that would pad it.
pub(crate) fn check_aead_lengths(
    alg: AeadAlgorithm,
    key: &[u8],
    nonce: &[u8],
) -> Result<(), CatError> {
    if key.len() != alg.key_len() {
        return Err(CatError::KeyOperationFailed(format!(
            "AEAD key must be {} bytes, got {}",
            alg.key_len(),
            key.len()
        )));
    }
    if nonce.len() != alg.nonce_len() {
        return Err(CatError::KeyOperationFailed(format!(
            "AEAD nonce must be {} bytes, got {}",
            alg.nonce_len(),
            nonce.len()
        )));
    }
    Ok(())
}

// `p256::ecdsa::SigningKey` zeroizes its scalar on drop.
struct Es256Signer {
    key: EcSigningKey,
    public: EcVerifyingKey,
}

impl Es256Signer {
    fn new(key: EcSigningKey) -> Self {
        let public = *key.verifying_key();
        Self { key, public }
    }
}

impl SigningKeyHandle for Es256Signer {
    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::Es256
    }

    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, CatError> {
        // RFC 6979 deterministic nonce: no RNG dependency at sign time.
        let sig: EcSignature = self.key.sign(msg);
        Ok(sig.to_bytes().to_vec())
    }

    fn public_key_spki_der(&self) -> Result<Vec<u8>, CatError> {
        spki_of(&self.public)
    }
}

struct Es256Verifier(EcVerifyingKey);

impl VerifyingKeyHandle for Es256Verifier {
    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::Es256
    }

    fn verify(&self, msg: &[u8], signature: &[u8]) -> Result<(), CatError> {
        let sig = EcSignature::from_slice(signature)
            .map_err(|_| CatError::SignatureVerificationFailed)?;
        self.0
            .verify(msg, &sig)
            .map_err(|_| CatError::SignatureVerificationFailed)
    }

    fn spki_der(&self) -> Result<Vec<u8>, CatError> {
        spki_of(&self.0)
    }
}

// `rsa::pss::SigningKey` zeroizes the private key on drop.
struct Ps256Signer {
    key: PssSigningKey<Sha256>,
    public: RsaPublicKey,
}

impl Ps256Signer {
    fn new(key: RsaPrivateKey) -> Self {
        let public = key.to_public_key();
        Self {
            key: PssSigningKey::<Sha256>::new(key),
            public,
        }
    }
}

impl SigningKeyHandle for Ps256Signer {
    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::Ps256
    }

    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, CatError> {
        // `PssSigningKey::new` fixes the salt at the digest length (32).
        let sig = self
            .key
            .try_sign_with_rng(&mut OsRng, msg)
            .map_err(|_| key_err("PS256 signing failed"))?;
        Ok(sig.to_vec())
    }

    fn public_key_spki_der(&self) -> Result<Vec<u8>, CatError> {
        spki_of(&self.public)
    }
}

struct Ps256Verifier {
    key: PssVerifyingKey<Sha256>,
    public: RsaPublicKey,
}

impl VerifyingKeyHandle for Ps256Verifier {
    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::Ps256
    }

    fn verify(&self, msg: &[u8], signature: &[u8]) -> Result<(), CatError> {
        let sig =
            PssSignature::try_from(signature).map_err(|_| CatError::SignatureVerificationFailed)?;
        // `PssVerifyingKey::new` requires the salt to be exactly 32 bytes.
        self.key
            .verify(msg, &sig)
            .map_err(|_| CatError::SignatureVerificationFailed)
    }

    fn spki_der(&self) -> Result<Vec<u8>, CatError> {
        spki_of(&self.public)
    }
}

fn spki_of(key: &impl EncodePublicKey) -> Result<Vec<u8>, CatError> {
    key.to_public_key_der()
        .map(|doc| doc.into_vec())
        .map_err(|_| key_err("public key encoding failed"))
}

#[cfg(feature = "pqc")]
use super::mldsa::MlDsaParameterSet;

#[cfg(feature = "pqc")]
mod pqc {
    use super::super::mldsa::{self, ML_DSA_SEED_BYTES, MlDsaParameterSet};
    use super::super::provider::{
        CryptoProvider, SignatureAlgorithm, SigningKeyHandle, VerifyingKeyHandle,
    };
    use super::key_err;
    use crate::CatError;
    use ml_dsa::signature::{Keypair, Signer, Verifier};
    use ml_dsa::{
        EncodedVerifyingKey, MlDsa65, MlDsa87, MlDsaParams, Signature, SigningKey, VerifyingKey,
    };
    use zeroize::Zeroizing;

    pub(super) fn generate(
        provider: &dyn CryptoProvider,
        set: MlDsaParameterSet,
    ) -> Result<Box<dyn SigningKeyHandle>, CatError> {
        let mut seed = Zeroizing::new([0u8; ML_DSA_SEED_BYTES]);
        provider.fill_random(seed.as_mut())?;
        Ok(signer(set, &seed))
    }

    pub(super) fn signer_from_pkcs8(
        set: MlDsaParameterSet,
        der: &[u8],
    ) -> Result<Box<dyn SigningKeyHandle>, CatError> {
        let seed = mldsa::seed_from_pkcs8(set, der)
            .ok_or_else(|| key_err("invalid ML-DSA PKCS#8 private key"))?;
        Ok(signer(set, &seed))
    }

    pub(super) fn verifier_from_spki(
        set: MlDsaParameterSet,
        der: &[u8],
    ) -> Result<Box<dyn VerifyingKeyHandle>, CatError> {
        let raw = mldsa::public_key_from_spki(set, der)
            .ok_or_else(|| key_err("invalid ML-DSA public key"))?;
        match set {
            MlDsaParameterSet::MlDsa65 => MlDsaVerifier::<MlDsa65>::boxed(set, raw),
            MlDsaParameterSet::MlDsa87 => MlDsaVerifier::<MlDsa87>::boxed(set, raw),
        }
    }

    fn signer(set: MlDsaParameterSet, seed: &[u8; ML_DSA_SEED_BYTES]) -> Box<dyn SigningKeyHandle> {
        match set {
            MlDsaParameterSet::MlDsa65 => Box::new(MlDsaSigner::<MlDsa65>::from_seed(set, seed)),
            MlDsaParameterSet::MlDsa87 => Box::new(MlDsaSigner::<MlDsa87>::from_seed(set, seed)),
        }
    }

    // With the `zeroize` feature, `ml_dsa::SigningKey` wipes both the seed
    // and the expanded key on drop.
    struct MlDsaSigner<P: MlDsaParams> {
        set: MlDsaParameterSet,
        key: SigningKey<P>,
        spki: Vec<u8>,
    }

    impl<P: MlDsaParams> MlDsaSigner<P> {
        fn from_seed(set: MlDsaParameterSet, seed: &[u8; ML_DSA_SEED_BYTES]) -> Self {
            let key = SigningKey::<P>::from_seed(&(*seed).into());
            let spki = [set.spki_prefix().as_slice(), &key.verifying_key().encode()].concat();
            Self { set, key, spki }
        }
    }

    impl<P: MlDsaParams> SigningKeyHandle for MlDsaSigner<P> {
        fn algorithm(&self) -> SignatureAlgorithm {
            self.set.signature_algorithm()
        }

        fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, CatError> {
            // FIPS 204 deterministic variant, empty context: no RNG
            // dependency at sign time (the ML-DSA analogue of RFC 6979).
            let sig: Signature<P> = self
                .key
                .try_sign(msg)
                .map_err(|_| key_err("ML-DSA signing failed"))?;
            Ok(sig.encode().to_vec())
        }

        fn public_key_spki_der(&self) -> Result<Vec<u8>, CatError> {
            Ok(self.spki.clone())
        }
    }

    struct MlDsaVerifier<P: MlDsaParams> {
        set: MlDsaParameterSet,
        key: VerifyingKey<P>,
    }

    impl<P: MlDsaParams + 'static> MlDsaVerifier<P> {
        fn boxed(
            set: MlDsaParameterSet,
            raw: &[u8],
        ) -> Result<Box<dyn VerifyingKeyHandle>, CatError> {
            // Every correctly sized string is a well-formed ML-DSA public
            // key (rho || packed 10-bit t1), so only the length can fail.
            let encoded = EncodedVerifyingKey::<P>::try_from(raw)
                .map_err(|_| key_err("invalid ML-DSA public key"))?;
            Ok(Box::new(Self {
                set,
                key: VerifyingKey::decode(&encoded),
            }))
        }
    }

    impl<P: MlDsaParams> VerifyingKeyHandle for MlDsaVerifier<P> {
        fn algorithm(&self) -> SignatureAlgorithm {
            self.set.signature_algorithm()
        }

        fn verify(&self, msg: &[u8], signature: &[u8]) -> Result<(), CatError> {
            // `try_from` rejects wrong lengths and malformed hint encodings.
            let sig = Signature::<P>::try_from(signature)
                .map_err(|_| CatError::SignatureVerificationFailed)?;
            self.key
                .verify(msg, &sig)
                .map_err(|_| CatError::SignatureVerificationFailed)
        }

        fn spki_der(&self) -> Result<Vec<u8>, CatError> {
            mldsa::spki(self.set, &self.key.encode())
                .ok_or_else(|| key_err("ML-DSA public key encoding failed"))
        }
    }
}
