// SPDX-FileCopyrightText: Copyright (c) 2022 Quicr
// SPDX-License-Identifier: BSD-2-Clause

//! BoringSSL [`CryptoProvider`] via Cloudflare's
//! [`boring`](https://github.com/cloudflare/boring) bindings.
//!
//! Enabled by the `boringssl` feature, which also makes this the built-in
//! default provider. BoringSSL wipes key material in `OPENSSL_free`, so
//! dropping a key handle zeroizes the private key.

use super::provider::{
    AeadAlgorithm, CryptoProvider, SignatureAlgorithm, SigningKeyHandle, VerifyingKeyHandle,
    is_single_der_sequence,
};
use super::rustcrypto::check_aead_lengths;
use crate::CatError;
use boring::aead::{AeadCtx, Algorithm as AeadAlg};
use boring::bn::BigNum;
use boring::ec::{EcGroup, EcKey, EcKeyRef};
use boring::ecdsa::EcdsaSig;
use boring::hash::MessageDigest;
use boring::nid::Nid;
use boring::pkey::{HasPublic, Id, PKey, Private, Public};
use boring::rsa::{Padding, Rsa};
use boring::sign::{RsaPssSaltlen, Signer, Verifier};

/// BoringSSL-backed provider.
#[derive(Debug, Clone, Copy, Default)]
pub struct BoringSslProvider;

/// Shared instance, for APIs that take `&'static dyn CryptoProvider`.
pub static BORINGSSL: BoringSslProvider = BoringSslProvider;

const P256_FIELD_BYTES: usize = 32;
const ES256_SIG_BYTES: usize = 2 * P256_FIELD_BYTES;

fn key_err(context: &str) -> CatError {
    CatError::KeyOperationFailed(context.to_string())
}

fn p256_group() -> Result<EcGroup, CatError> {
    EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).map_err(|_| key_err("P-256 unavailable"))
}

/// Reject anything that is not a valid point on P-256.
fn check_p256<T: HasPublic>(key: &EcKeyRef<T>) -> Result<(), CatError> {
    if key.group().curve_name() != Some(Nid::X9_62_PRIME256V1) {
        return Err(key_err("ES256 key is not on P-256"));
    }
    key.check_key().map_err(|_| key_err("invalid P-256 key"))
}

fn check_rsa<T>(pkey: &PKey<T>) -> Result<(), CatError> {
    if pkey.id() != Id::RSA {
        return Err(key_err("PS256 key is not an RSA key"));
    }
    Ok(())
}

fn parse_pkcs8(der: &[u8]) -> Result<PKey<Private>, CatError> {
    PKey::private_key_from_pkcs8(der).map_err(|_| key_err("invalid PKCS#8 private key"))
}

fn aead_alg(alg: AeadAlgorithm) -> AeadAlg {
    match alg {
        AeadAlgorithm::Aes128Gcm => AeadAlg::aes_128_gcm(),
        AeadAlgorithm::Aes256Gcm => AeadAlg::aes_256_gcm(),
    }
}

/// The GCM variant whose nonce BoringSSL draws from its own DRBG and appends
/// after the tag (FIPS 140-3 IG C.H, scenario 2).
fn aead_alg_randnonce(alg: AeadAlgorithm) -> AeadAlg {
    // SAFETY: both functions return pointers to static `EVP_AEAD` tables.
    unsafe {
        AeadAlg::from_ptr(match alg {
            AeadAlgorithm::Aes128Gcm => boring_sys::EVP_aead_aes_128_gcm_randnonce(),
            AeadAlgorithm::Aes256Gcm => boring_sys::EVP_aead_aes_256_gcm_randnonce(),
        })
    }
}

impl CryptoProvider for BoringSslProvider {
    fn name(&self) -> &'static str {
        "boringssl"
    }

    fn fips_mode(&self) -> bool {
        boring::fips::enabled()
    }

    #[inline]
    fn sha256(&self, data: &[u8]) -> [u8; 32] {
        boring::sha::sha256(data)
    }

    #[inline]
    fn sha512_256(&self, data: &[u8]) -> [u8; 32] {
        boring::sha::sha512_256(data)
    }

    fn hmac_sha256(&self, key: &[u8], data: &[u8]) -> Result<[u8; 32], CatError> {
        boring::hash::hmac_sha256(key, data).map_err(|_| key_err("HMAC-SHA256 failed"))
    }

    fn fill_random(&self, buf: &mut [u8]) -> Result<(), CatError> {
        // `rand_bytes` asserts `len <= c_int::MAX`; chunk so no caller can
        // reach that assertion.
        for chunk in buf.chunks_mut(1 << 20) {
            boring::rand::rand_bytes(chunk).map_err(|_| key_err("BoringSSL RNG failed"))?;
        }
        Ok(())
    }

    fn generate_signing_key(
        &self,
        alg: SignatureAlgorithm,
    ) -> Result<Box<dyn SigningKeyHandle>, CatError> {
        match alg {
            SignatureAlgorithm::Es256 => {
                let group = p256_group()?;
                let key =
                    EcKey::generate(&group).map_err(|_| key_err("P-256 key generation failed"))?;
                Ok(Box::new(Es256Signer(key)))
            }
            SignatureAlgorithm::Ps256 => {
                let rsa = Rsa::generate(2048).map_err(|_| key_err("RSA key generation failed"))?;
                let pkey = PKey::from_rsa(rsa).map_err(|_| key_err("RSA key wrap failed"))?;
                Ok(Box::new(Ps256Signer(pkey)))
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
                let pkey = parse_pkcs8(der)?;
                if pkey.id() != Id::EC {
                    return Err(key_err("ES256 key is not an EC key"));
                }
                let key = pkey.ec_key().map_err(|_| key_err("invalid EC key"))?;
                check_p256(&key)?;
                Ok(Box::new(Es256Signer(key)))
            }
            SignatureAlgorithm::Ps256 => {
                let pkey = parse_pkcs8(der)?;
                check_rsa(&pkey)?;
                let rsa = pkey.rsa().map_err(|_| key_err("invalid RSA key"))?;
                if !rsa.check_key().unwrap_or(false) {
                    return Err(key_err("inconsistent RSA private key"));
                }
                Ok(Box::new(Ps256Signer(pkey)))
            }
            // BoringSSL has no ML-DSA PKCS#8 parser; the crate's canonical
            // one keeps both providers accepting identical bytes.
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
        if !is_single_der_sequence(der) {
            return Err(key_err("invalid public key DER"));
        }
        match alg {
            SignatureAlgorithm::Es256 => {
                let key = EcKey::<Public>::public_key_from_der(der)
                    .map_err(|_| key_err("invalid ES256 public key"))?;
                check_p256(&key)?;
                Ok(Box::new(Es256Verifier(key)))
            }
            SignatureAlgorithm::Ps256 => {
                let rsa = Rsa::<Public>::public_key_from_der(der)
                    .map_err(|_| key_err("invalid PS256 public key"))?;
                let pkey = PKey::from_rsa(rsa).map_err(|_| key_err("RSA key wrap failed"))?;
                check_rsa(&pkey)?;
                Ok(Box::new(Ps256Verifier(pkey)))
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
        let mut ctx = AeadCtx::new_default_tag(&aead_alg(alg), key)
            .map_err(|_| key_err("invalid AEAD key"))?;
        let tag_len = alg.tag_len();
        let mut out = Vec::with_capacity(plaintext.len() + tag_len);
        out.extend_from_slice(plaintext);
        out.resize(plaintext.len() + tag_len, 0);
        let (body, tag) = out.split_at_mut(plaintext.len());
        let written = ctx
            .seal_in_place_mut(nonce, body, tag, aad)
            .map_err(|_| key_err("AEAD seal failed"))?
            .len();
        if written != tag_len {
            return Err(key_err("AEAD seal produced unexpected tag length"));
        }
        Ok(out)
    }

    fn aead_seal_random_nonce(
        &self,
        alg: AeadAlgorithm,
        key: &[u8],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), CatError> {
        if key.len() != alg.key_len() {
            return Err(key_err("invalid AEAD key"));
        }
        let mut ctx = AeadCtx::new_default_tag(&aead_alg_randnonce(alg), key)
            .map_err(|_| key_err("invalid AEAD key"))?;
        // Output is `ciphertext || tag || nonce`; the trailer is sized
        // exactly, so anything else from BoringSSL is an error.
        let (tag_len, nonce_len) = (alg.tag_len(), alg.nonce_len());
        let mut out = Vec::with_capacity(plaintext.len() + tag_len + nonce_len);
        out.extend_from_slice(plaintext);
        out.resize(plaintext.len() + tag_len + nonce_len, 0);
        let (body, trailer) = out.split_at_mut(plaintext.len());
        let written = ctx
            .seal_in_place_mut(&[], body, trailer, aad)
            .map_err(|_| key_err("AEAD seal failed"))?
            .len();
        if written != tag_len + nonce_len {
            return Err(key_err("AEAD seal produced unexpected trailer length"));
        }
        let nonce = out.split_off(plaintext.len() + tag_len);
        Ok((nonce, out))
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
        let tag_len = alg.tag_len();
        let body_len = ciphertext_and_tag
            .len()
            .checked_sub(tag_len)
            .ok_or_else(|| key_err("AEAD authentication failed"))?;
        let (body, tag) = ciphertext_and_tag.split_at(body_len);
        let mut ctx = AeadCtx::new_default_tag(&aead_alg(alg), key)
            .map_err(|_| key_err("invalid AEAD key"))?;
        let mut out = body.to_vec();
        if ctx.open_in_place_mut(nonce, &mut out, tag, aad).is_err() {
            // BoringSSL leaves unauthenticated bytes in the buffer on
            // failure; wipe them before the allocation is released.
            zeroize::Zeroize::zeroize(&mut out);
            return Err(key_err("AEAD authentication failed"));
        }
        Ok(out)
    }
}

struct Es256Signer(EcKey<Private>);

impl SigningKeyHandle for Es256Signer {
    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::Es256
    }

    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, CatError> {
        // BoringSSL's ECDSA_do_sign derives the nonce from the private key,
        // the digest and fresh entropy, so an RNG fault cannot repeat k.
        let digest = boring::sha::sha256(msg);
        let sig = EcdsaSig::sign(&digest, &self.0).map_err(|_| key_err("ES256 signing failed"))?;
        let mut out = sig
            .r()
            .to_vec_padded(P256_FIELD_BYTES)
            .map_err(|_| key_err("ES256 signature encoding failed"))?;
        out.extend_from_slice(
            &sig.s()
                .to_vec_padded(P256_FIELD_BYTES)
                .map_err(|_| key_err("ES256 signature encoding failed"))?,
        );
        Ok(out)
    }

    fn public_key_spki_der(&self) -> Result<Vec<u8>, CatError> {
        self.0
            .public_key_to_der()
            .map_err(|_| key_err("public key encoding failed"))
    }
}

struct Es256Verifier(EcKey<Public>);

impl VerifyingKeyHandle for Es256Verifier {
    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::Es256
    }

    fn verify(&self, msg: &[u8], signature: &[u8]) -> Result<(), CatError> {
        if signature.len() != ES256_SIG_BYTES {
            return Err(CatError::SignatureVerificationFailed);
        }
        let (r, s) = signature.split_at(P256_FIELD_BYTES);
        let r = BigNum::from_slice(r).map_err(|_| CatError::SignatureVerificationFailed)?;
        let s = BigNum::from_slice(s).map_err(|_| CatError::SignatureVerificationFailed)?;
        let sig = EcdsaSig::from_private_components(r, s)
            .map_err(|_| CatError::SignatureVerificationFailed)?;
        // ECDSA_do_verify rejects r or s outside [1, n-1].
        match sig.verify(&boring::sha::sha256(msg), &self.0) {
            Ok(true) => Ok(()),
            _ => Err(CatError::SignatureVerificationFailed),
        }
    }

    fn spki_der(&self) -> Result<Vec<u8>, CatError> {
        self.0
            .public_key_to_der()
            .map_err(|_| key_err("public key encoding failed"))
    }
}

/// Apply the RFC 8230 PS256 parameters: PSS padding, MGF1-SHA-256 and a
/// salt equal to the digest length. Both signer and verifier pin all three
/// so BoringSSL never falls back to its auto-detected salt length.
macro_rules! pss_params {
    ($ctx:expr) => {{
        let ctx = $ctx;
        ctx.set_rsa_padding(Padding::PKCS1_PSS)
            .and_then(|_| ctx.set_rsa_pss_saltlen(RsaPssSaltlen::DIGEST_LENGTH))
            .and_then(|_| ctx.set_rsa_mgf1_md(MessageDigest::sha256()))
    }};
}

struct Ps256Signer(PKey<Private>);

impl SigningKeyHandle for Ps256Signer {
    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::Ps256
    }

    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, CatError> {
        let mut signer = Signer::new(MessageDigest::sha256(), &self.0)
            .map_err(|_| key_err("PS256 signer init failed"))?;
        pss_params!(&mut signer).map_err(|_| key_err("PS256 parameter setup failed"))?;
        signer
            .sign_oneshot_to_vec(msg)
            .map_err(|_| key_err("PS256 signing failed"))
    }

    fn public_key_spki_der(&self) -> Result<Vec<u8>, CatError> {
        self.0
            .public_key_to_der()
            .map_err(|_| key_err("public key encoding failed"))
    }
}

struct Ps256Verifier(PKey<Public>);

impl VerifyingKeyHandle for Ps256Verifier {
    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::Ps256
    }

    fn verify(&self, msg: &[u8], signature: &[u8]) -> Result<(), CatError> {
        if signature.len() != self.0.size() {
            return Err(CatError::SignatureVerificationFailed);
        }
        let mut verifier = Verifier::new(MessageDigest::sha256(), &self.0)
            .map_err(|_| CatError::SignatureVerificationFailed)?;
        pss_params!(&mut verifier).map_err(|_| CatError::SignatureVerificationFailed)?;
        match verifier.verify_oneshot(signature, msg) {
            Ok(true) => Ok(()),
            _ => Err(CatError::SignatureVerificationFailed),
        }
    }

    fn spki_der(&self) -> Result<Vec<u8>, CatError> {
        self.0
            .public_key_to_der()
            .map_err(|_| key_err("public key encoding failed"))
    }
}

#[cfg(feature = "pqc")]
use super::mldsa::MlDsaParameterSet;

#[cfg(feature = "pqc")]
mod pqc {
    //! ML-DSA-65 / ML-DSA-87 on BoringSSL.
    //!
    //! The private key is driven through `boring-sys` directly rather than
    //! `boring::mldsa::MlDsaPrivateKey`, whose `Drop` wipes only the seed
    //! and frees the expanded key (s1, s2, t0, K; ~24 KiB for ML-DSA-65,
    //! ~34 KiB for ML-DSA-87) uncleared. Here the whole key struct is
    //! `OPENSSL_cleanse`d on drop. The public key holds no secrets and uses
    //! the safe `boring::mldsa` wrapper.

    use super::super::mldsa::{self, ML_DSA_SEED_BYTES, MlDsaParameterSet};
    use super::super::provider::{
        CryptoProvider, SignatureAlgorithm, SigningKeyHandle, VerifyingKeyHandle,
    };
    use super::key_err;
    use crate::CatError;
    use boring::mldsa::{Algorithm, MlDsaPublicKey};
    use boring_sys as ffi;
    use std::ffi::c_int;
    use std::mem::{MaybeUninit, size_of};
    use zeroize::Zeroizing;

    /// One BoringSSL ML-DSA parameter set: its key structs and entry points.
    trait Params: 'static {
        /// `MLDSAxx_private_key`: plain bytes, only read through `const`
        /// pointers by `sign`, so sharing it across threads is sound.
        type Private: Send + Sync;
        type Public;
        const SET: MlDsaParameterSet;
        const FROM_SEED: unsafe extern "C" fn(*mut Self::Private, *const u8, usize) -> c_int;
        const PUBLIC_FROM_PRIVATE: unsafe extern "C" fn(
            *mut Self::Public,
            *const Self::Private,
        ) -> c_int;
        const MARSHAL_PUBLIC: unsafe extern "C" fn(*mut ffi::CBB, *const Self::Public) -> c_int;
        const SIGN: unsafe extern "C" fn(
            *mut u8,
            *const Self::Private,
            *const u8,
            usize,
            *const u8,
            usize,
        ) -> c_int;
    }

    macro_rules! params {
        ($marker:ident, $set:expr, $private:ident, $public:ident, $from_seed:ident,
         $public_from_private:ident, $marshal:ident, $sign:ident) => {
            struct $marker;
            impl Params for $marker {
                type Private = ffi::$private;
                type Public = ffi::$public;
                const SET: MlDsaParameterSet = $set;
                const FROM_SEED: unsafe extern "C" fn(
                    *mut Self::Private,
                    *const u8,
                    usize,
                ) -> c_int = ffi::$from_seed;
                const PUBLIC_FROM_PRIVATE: unsafe extern "C" fn(
                    *mut Self::Public,
                    *const Self::Private,
                ) -> c_int = ffi::$public_from_private;
                const MARSHAL_PUBLIC: unsafe extern "C" fn(
                    *mut ffi::CBB,
                    *const Self::Public,
                ) -> c_int = ffi::$marshal;
                const SIGN: unsafe extern "C" fn(
                    *mut u8,
                    *const Self::Private,
                    *const u8,
                    usize,
                    *const u8,
                    usize,
                ) -> c_int = ffi::$sign;
            }
        };
    }

    params!(
        Ml65,
        MlDsaParameterSet::MlDsa65,
        MLDSA65_private_key,
        MLDSA65_public_key,
        MLDSA65_private_key_from_seed,
        MLDSA65_public_from_private,
        MLDSA65_marshal_public_key,
        MLDSA65_sign
    );
    params!(
        Ml87,
        MlDsaParameterSet::MlDsa87,
        MLDSA87_private_key,
        MLDSA87_public_key,
        MLDSA87_private_key_from_seed,
        MLDSA87_public_from_private,
        MLDSA87_marshal_public_key,
        MLDSA87_sign
    );

    pub(super) fn generate(
        provider: &dyn CryptoProvider,
        set: MlDsaParameterSet,
    ) -> Result<Box<dyn SigningKeyHandle>, CatError> {
        let mut seed = Zeroizing::new([0u8; ML_DSA_SEED_BYTES]);
        provider.fill_random(seed.as_mut())?;
        signer(set, &seed)
    }

    pub(super) fn signer_from_pkcs8(
        set: MlDsaParameterSet,
        der: &[u8],
    ) -> Result<Box<dyn SigningKeyHandle>, CatError> {
        let seed = mldsa::seed_from_pkcs8(set, der)
            .ok_or_else(|| key_err("invalid ML-DSA PKCS#8 private key"))?;
        signer(set, &seed)
    }

    pub(super) fn verifier_from_spki(
        set: MlDsaParameterSet,
        der: &[u8],
    ) -> Result<Box<dyn VerifyingKeyHandle>, CatError> {
        let raw = mldsa::public_key_from_spki(set, der)
            .ok_or_else(|| key_err("invalid ML-DSA public key"))?;
        let algorithm = match set {
            MlDsaParameterSet::MlDsa65 => Algorithm::MlDsa65,
            MlDsaParameterSet::MlDsa87 => Algorithm::MlDsa87,
        };
        let key = MlDsaPublicKey::from_slice(algorithm, raw)
            .map_err(|_| key_err("invalid ML-DSA public key"))?;
        let spki = mldsa::spki(set, raw).ok_or_else(|| key_err("invalid ML-DSA public key"))?;
        Ok(Box::new(MlDsaVerifier { set, key, spki }))
    }

    fn signer(
        set: MlDsaParameterSet,
        seed: &[u8; ML_DSA_SEED_BYTES],
    ) -> Result<Box<dyn SigningKeyHandle>, CatError> {
        Ok(match set {
            MlDsaParameterSet::MlDsa65 => Box::new(MlDsaSigner::<Ml65>::from_seed(seed)?),
            MlDsaParameterSet::MlDsa87 => Box::new(MlDsaSigner::<Ml87>::from_seed(seed)?),
        })
    }

    struct MlDsaSigner<P: Params> {
        key: Box<P::Private>,
        spki: Vec<u8>,
    }

    impl<P: Params> MlDsaSigner<P> {
        fn from_seed(seed: &[u8; ML_DSA_SEED_BYTES]) -> Result<Self, CatError> {
            ffi::init();
            // SAFETY: the struct is an opaque byte union, for which all-zero
            // is a valid value; BoringSSL overwrites it below.
            let key: Box<P::Private> = Box::new(unsafe { std::mem::zeroed() });
            // Construct first so `Drop` cleanses on every exit path below.
            let mut signer = Self {
                key,
                spki: Vec::new(),
            };
            // SAFETY: valid out-pointer and a seed buffer of `seed.len()` bytes.
            if unsafe { (P::FROM_SEED)(&mut *signer.key, seed.as_ptr(), seed.len()) } != 1 {
                return Err(key_err("ML-DSA key expansion failed"));
            }

            let mut public = MaybeUninit::<P::Public>::uninit();
            // SAFETY: `public` is a valid out-pointer; the key was initialised above.
            if unsafe { (P::PUBLIC_FROM_PRIVATE)(public.as_mut_ptr(), &*signer.key) } != 1 {
                return Err(key_err("ML-DSA public key derivation failed"));
            }
            let mut raw = vec![0u8; P::SET.public_key_len()];
            let mut cbb = MaybeUninit::<ffi::CBB>::uninit();
            // SAFETY: a fixed CBB over `raw`, which outlives it; the public
            // key was initialised by `PUBLIC_FROM_PRIVATE`.
            let written = unsafe {
                if ffi::CBB_init_fixed(cbb.as_mut_ptr(), raw.as_mut_ptr(), raw.len()) != 1 {
                    return Err(key_err("ML-DSA public key encoding failed"));
                }
                let ok = (P::MARSHAL_PUBLIC)(cbb.as_mut_ptr(), public.as_ptr());
                let len = ffi::CBB_len(cbb.as_ptr());
                ffi::CBB_cleanup(cbb.as_mut_ptr());
                (ok == 1).then_some(len)
            };
            if written != Some(raw.len()) {
                return Err(key_err("ML-DSA public key encoding failed"));
            }
            signer.spki = mldsa::spki(P::SET, &raw)
                .ok_or_else(|| key_err("ML-DSA public key encoding failed"))?;
            Ok(signer)
        }
    }

    impl<P: Params> Drop for MlDsaSigner<P> {
        fn drop(&mut self) {
            // SAFETY: wipes exactly the bytes of the owned key struct.
            unsafe {
                ffi::OPENSSL_cleanse(
                    (&mut *self.key as *mut P::Private).cast(),
                    size_of::<P::Private>(),
                );
            }
        }
    }

    impl<P: Params> SigningKeyHandle for MlDsaSigner<P> {
        fn algorithm(&self) -> SignatureAlgorithm {
            P::SET.signature_algorithm()
        }

        fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, CatError> {
            let mut sig = vec![0u8; P::SET.signature_len()];
            // SAFETY: `sig` holds exactly the parameter set's signature
            // length; `msg` is a valid slice; a NULL/0 context selects the
            // empty context. This is BoringSSL's hedged ML-DSA.Sign.
            let ok = unsafe {
                (P::SIGN)(
                    sig.as_mut_ptr(),
                    &*self.key,
                    msg.as_ptr(),
                    msg.len(),
                    std::ptr::null(),
                    0,
                )
            };
            if ok != 1 {
                return Err(key_err("ML-DSA signing failed"));
            }
            Ok(sig)
        }

        fn public_key_spki_der(&self) -> Result<Vec<u8>, CatError> {
            Ok(self.spki.clone())
        }
    }

    struct MlDsaVerifier {
        set: MlDsaParameterSet,
        key: MlDsaPublicKey,
        spki: Vec<u8>,
    }

    impl VerifyingKeyHandle for MlDsaVerifier {
        fn algorithm(&self) -> SignatureAlgorithm {
            self.set.signature_algorithm()
        }

        fn verify(&self, msg: &[u8], signature: &[u8]) -> Result<(), CatError> {
            self.key
                .verify(msg, signature)
                .map_err(|_| CatError::SignatureVerificationFailed)
        }

        fn spki_der(&self) -> Result<Vec<u8>, CatError> {
            Ok(self.spki.clone())
        }
    }
}
