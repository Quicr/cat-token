// SPDX-FileCopyrightText: Copyright (c) 2022 Quicr
// SPDX-License-Identifier: BSD-2-Clause

//! Conformance suite for [`CryptoProvider`] implementations.
//!
//! A new backend is ready for use once [`check_provider`] passes for it and
//! [`check_interop`] passes against [`RUST_CRYPTO`](super::RUST_CRYPTO):
//!
//! ```
//! use cat_token::crypto::{RUST_CRYPTO, conformance};
//!
//! conformance::check_provider(&RUST_CRYPTO).unwrap();
//! ```
//!
//! The suite covers published known-answer vectors (FIPS 180-4, RFC 4231,
//! the GCM specification, RFC 6979, and with the `pqc` feature the RFC 9881
//! ML-DSA-65 and ML-DSA-87 example keys), the error contract on malformed
//! input, key-type confusion, and tamper detection. PS256 key generation is
//! slow in unoptimised builds, so expect a few seconds per provider.

use super::provider::{AeadAlgorithm, CryptoProvider, SignatureAlgorithm};
use crate::CatError;

/// A failed conformance check: which check failed, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConformanceFailure {
    /// Name of the provider under test.
    pub provider: &'static str,
    /// Short identifier of the failing check.
    pub check: &'static str,
    /// Human-readable detail.
    pub detail: String,
}

impl std::fmt::Display for ConformanceFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "[{}] {}: {}", self.provider, self.check, self.detail)
    }
}

impl std::error::Error for ConformanceFailure {}

type Check = Result<(), ConformanceFailure>;

struct Ctx {
    provider: &'static dyn CryptoProvider,
}

impl Ctx {
    fn fail(&self, check: &'static str, detail: impl Into<String>) -> ConformanceFailure {
        ConformanceFailure {
            provider: self.provider.name(),
            check,
            detail: detail.into(),
        }
    }

    fn ensure(&self, ok: bool, check: &'static str, detail: impl Into<String>) -> Check {
        if ok {
            Ok(())
        } else {
            Err(self.fail(check, detail))
        }
    }

    fn ok<T>(&self, r: Result<T, CatError>, check: &'static str) -> Result<T, ConformanceFailure> {
        r.map_err(|e| self.fail(check, format!("unexpected error: {e}")))
    }

    fn rejects<T>(&self, r: Result<T, CatError>, check: &'static str) -> Check {
        self.ensure(r.is_err(), check, "accepted input that must be rejected")
    }

    fn verify_fails(&self, r: Result<(), CatError>, check: &'static str) -> Check {
        match r {
            Err(CatError::SignatureVerificationFailed) => Ok(()),
            Err(e) => Err(self.fail(
                check,
                format!("must return SignatureVerificationFailed, got {e}"),
            )),
            Ok(()) => Err(self.fail(check, "accepted an invalid signature")),
        }
    }
}

fn hex(s: &str) -> Vec<u8> {
    // Fixture literals only; never attacker input.
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("fixture hex"))
        .collect()
}

// FIPS 180-4 / NIST CSRC examples.
const SHA256_ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
const SHA256_EMPTY: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const SHA512_256_ABC: &str = "53048e2681941ef99b2e29b76b4c7dabe4c2d0c634fc6d46e0e2f13107e7af23";

// RFC 4231 test cases 1 and 6 (HMAC-SHA-256).
const HMAC_TC1: &str = "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7";
const HMAC_TC6: &str = "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54";

// GCM specification (McGrew & Viega) test cases 4 (AES-128) and 16 (AES-256).
const GCM_PT: &str = "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39";
const GCM_AAD: &str = "feedfacedeadbeeffeedfacedeadbeefabaddad2";
const GCM_IV: &str = "cafebabefacedbaddecaf888";
const GCM128_KEY: &str = "feffe9928665731c6d6a8f9467308308";
const GCM128_CT_TAG: &str = "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e0915bc94fbc3221a5db94fae95ae7121a47";
const GCM256_KEY: &str = "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308";
const GCM256_CT_TAG: &str = "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f66276fc6ece0f4e1768cddf8853bb2d551b";

// RFC 6979 A.2.5: P-256, SHA-256, message "sample".
const RFC6979_UX: &str = "60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6";
const RFC6979_UY: &str = "7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299";
const RFC6979_SIG: &str = "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8";

// P-256 SubjectPublicKeyInfo prefix (id-ecPublicKey, prime256v1, uncompressed point).
const P256_SPKI_PREFIX: &str = "3059301306072a8648ce3d020106082a8648ce3d030107034200";
// A P-384 key: right key type, wrong curve.
const P384_SPKI: &str = "3076301006072a8648ce3d020106052b81040022036200041aa6ceaa833a89d16728524cd36eedcf1d20bd813c71b405b1eecb43a9f2f176fde4955e0d91e525e81b53bb2dfb13311ea4425bc22ec25efad3f0b4ca27040e04b9ded8c64faba6d58543bc9a3ccea60aaf939872e4c1fbcd7ab80712da63dc";
// Ed25519 keys: wrong key type for both ES256 and PS256.
const ED25519_SPKI: &str =
    "302a300506032b657003210003e9571a33afe1cc37a7e6155b7cb6fbfe4c0f4d3daa5978f2b4fc26412c178b";
const ED25519_PKCS8: &str = "302e020100300506032b657004220420f8f2c008c47a141f6e88e8662cdb03980ad8ec94376e15cb09178beaf805f32d";

fn rfc6979_spki(flip_last_byte: bool) -> Vec<u8> {
    let mut der = hex(P256_SPKI_PREFIX);
    der.push(0x04);
    der.extend(hex(RFC6979_UX));
    der.extend(hex(RFC6979_UY));
    if flip_last_byte {
        *der.last_mut().expect("non-empty") ^= 0x01;
    }
    der
}

/// Run every single-provider check against `provider`.
pub fn check_provider(provider: &'static dyn CryptoProvider) -> Result<(), ConformanceFailure> {
    let c = Ctx { provider };
    c.ensure(
        !provider.name().is_empty(),
        "name",
        "provider name is empty",
    )?;
    check_digests(&c)?;
    check_hmac(&c)?;
    check_random(&c)?;
    check_aead(&c)?;
    check_es256(&c)?;
    check_ps256(&c)?;
    check_key_confusion(&c)?;
    #[cfg(feature = "pqc")]
    for (set, kat) in ML_DSA_EXAMPLE_SPKI_SHA256 {
        check_ml_dsa(&c, set, kat)?;
    }
    Ok(())
}

fn check_digests(c: &Ctx) -> Check {
    let p = c.provider;
    c.ensure(
        p.sha256(b"abc").to_vec() == hex(SHA256_ABC),
        "sha256-kat",
        "SHA-256(\"abc\")",
    )?;
    c.ensure(
        p.sha256(b"").to_vec() == hex(SHA256_EMPTY),
        "sha256-kat",
        "SHA-256(\"\")",
    )?;
    c.ensure(
        p.sha512_256(b"abc").to_vec() == hex(SHA512_256_ABC),
        "sha512_256-kat",
        "SHA-512/256(\"abc\")",
    )
}

fn check_hmac(c: &Ctx) -> Check {
    let p = c.provider;
    let tc1 = c.ok(p.hmac_sha256(&[0x0b; 20], b"Hi There"), "hmac-kat")?;
    c.ensure(
        tc1.to_vec() == hex(HMAC_TC1),
        "hmac-kat",
        "RFC 4231 test case 1",
    )?;
    // Test case 6 exercises the longer-than-block-size key path.
    let tc6 = c.ok(
        p.hmac_sha256(
            &[0xaa; 131],
            b"Test Using Larger Than Block-Size Key - Hash Key First",
        ),
        "hmac-kat",
    )?;
    c.ensure(
        tc6.to_vec() == hex(HMAC_TC6),
        "hmac-kat",
        "RFC 4231 test case 6",
    )
}

fn check_random(c: &Ctx) -> Check {
    let p = c.provider;
    c.ok(p.fill_random(&mut []), "random-empty")?;
    let (mut a, mut b) = ([0u8; 32], [0u8; 32]);
    c.ok(p.fill_random(&mut a), "random")?;
    c.ok(p.fill_random(&mut b), "random")?;
    c.ensure(a != [0u8; 32] && a != b, "random", "RNG output is constant")
}

fn check_aead(c: &Ctx) -> Check {
    let p = c.provider;
    let (pt, aad, iv) = (hex(GCM_PT), hex(GCM_AAD), hex(GCM_IV));
    for (alg, key, expected) in [
        (
            AeadAlgorithm::Aes128Gcm,
            hex(GCM128_KEY),
            hex(GCM128_CT_TAG),
        ),
        (
            AeadAlgorithm::Aes256Gcm,
            hex(GCM256_KEY),
            hex(GCM256_CT_TAG),
        ),
    ] {
        let sealed = c.ok(p.aead_seal(alg, &key, &iv, &aad, &pt), "aead-kat")?;
        c.ensure(sealed == expected, "aead-kat", format!("{alg:?} seal"))?;
        let opened = c.ok(p.aead_open(alg, &key, &iv, &aad, &sealed), "aead-kat")?;
        c.ensure(opened == pt, "aead-kat", format!("{alg:?} open"))?;

        // Every single-bit flip in ciphertext or tag must be rejected.
        for i in [0, sealed.len() / 2, sealed.len() - 1] {
            let mut t = sealed.clone();
            t[i] ^= 0x01;
            c.rejects(p.aead_open(alg, &key, &iv, &aad, &t), "aead-tamper")?;
        }
        c.rejects(
            p.aead_open(alg, &key, &iv, b"other aad", &sealed),
            "aead-aad",
        )?;
        c.rejects(
            p.aead_open(alg, &key, &iv, &aad, &sealed[..15]),
            "aead-short",
        )?;
        c.rejects(p.aead_seal(alg, &key[1..], &iv, &aad, &pt), "aead-key-len")?;
        c.rejects(
            p.aead_seal(alg, &key, &iv[1..], &aad, &pt),
            "aead-nonce-len",
        )?;
        c.rejects(
            p.aead_open(alg, &key, &iv[1..], &aad, &sealed),
            "aead-nonce-len",
        )?;

        let empty = c.ok(p.aead_seal(alg, &key, &iv, &[], &[]), "aead-empty")?;
        c.ensure(
            empty.len() == alg.tag_len(),
            "aead-empty",
            "empty seal is tag only",
        )?;
        c.ok(p.aead_open(alg, &key, &iv, &[], &empty), "aead-empty")?;

        // Provider-generated nonces: right length, fresh per call, and the
        // output opens under the returned nonce through `aead_open`.
        let (n1, ct1) = c.ok(
            p.aead_seal_random_nonce(alg, &key, &aad, &pt),
            "aead-random-nonce",
        )?;
        let (n2, ct2) = c.ok(
            p.aead_seal_random_nonce(alg, &key, &aad, &pt),
            "aead-random-nonce",
        )?;
        c.ensure(
            n1.len() == alg.nonce_len() && ct1.len() == pt.len() + alg.tag_len(),
            "aead-random-nonce",
            format!("{alg:?} nonce/ciphertext lengths"),
        )?;
        c.ensure(
            n1 != n2 && ct1 != ct2,
            "aead-random-nonce",
            "nonce repeated across calls",
        )?;
        let opened = c.ok(p.aead_open(alg, &key, &n1, &aad, &ct1), "aead-random-nonce")?;
        c.ensure(opened == pt, "aead-random-nonce", format!("{alg:?} open"))?;
        c.rejects(p.aead_open(alg, &key, &n2, &aad, &ct1), "aead-random-nonce")?;
        c.rejects(
            p.aead_seal_random_nonce(alg, &key[1..], &aad, &pt),
            "aead-key-len",
        )?;
    }
    Ok(())
}

fn check_es256(c: &Ctx) -> Check {
    let p = c.provider;
    let es = SignatureAlgorithm::Es256;

    // Known-answer verify against RFC 6979 A.2.5.
    let kat = c.ok(
        p.verifying_key_from_spki_der(es, &rfc6979_spki(false)),
        "es256-kat",
    )?;
    c.ok(kat.verify(b"sample", &hex(RFC6979_SIG)), "es256-kat")?;
    c.verify_fails(kat.verify(b"Sample", &hex(RFC6979_SIG)), "es256-kat-msg")?;
    c.rejects(
        p.verifying_key_from_spki_der(es, &rfc6979_spki(true)),
        "es256-off-curve",
    )?;

    let sk = c.ok(p.generate_signing_key(es), "es256-generate")?;
    c.ensure(
        sk.algorithm() == es,
        "es256-generate",
        "wrong algorithm tag",
    )?;
    let spki = c.ok(sk.public_key_spki_der(), "es256-spki")?;
    let vk = c.ok(p.verifying_key_from_spki_der(es, &spki), "es256-import")?;
    c.ensure(vk.algorithm() == es, "es256-import", "wrong algorithm tag")?;
    c.ensure(
        c.ok(vk.spki_der(), "es256-spki")? == spki,
        "es256-spki",
        "SPKI round trip",
    )?;

    let msg = b"cat-token conformance";
    let sig = c.ok(sk.sign(msg), "es256-sign")?;
    c.ensure(
        sig.len() == 64,
        "es256-sign",
        format!("{}-byte signature", sig.len()),
    )?;
    c.ok(vk.verify(msg, &sig), "es256-verify")?;
    c.verify_fails(vk.verify(b"cat-token conformancE", &sig), "es256-wrong-msg")?;
    let mut bad = sig.clone();
    bad[10] ^= 0x01;
    c.verify_fails(vk.verify(msg, &bad), "es256-tamper")?;
    c.verify_fails(vk.verify(msg, &sig[..63]), "es256-short")?;
    c.verify_fails(
        vk.verify(msg, &[sig.as_slice(), &[0]].concat()),
        "es256-long",
    )?;
    c.verify_fails(vk.verify(msg, &[0u8; 64]), "es256-zero")?;
    c.verify_fails(vk.verify(msg, &[0xffu8; 64]), "es256-out-of-range")?;
    c.verify_fails(vk.verify(msg, &[]), "es256-empty")?;
    Ok(())
}

fn check_ps256(c: &Ctx) -> Check {
    let p = c.provider;
    let ps = SignatureAlgorithm::Ps256;
    let sk = c.ok(p.generate_signing_key(ps), "ps256-generate")?;
    c.ensure(
        sk.algorithm() == ps,
        "ps256-generate",
        "wrong algorithm tag",
    )?;
    let spki = c.ok(sk.public_key_spki_der(), "ps256-spki")?;
    let vk = c.ok(p.verifying_key_from_spki_der(ps, &spki), "ps256-import")?;

    let msg = b"cat-token conformance";
    let sig = c.ok(sk.sign(msg), "ps256-sign")?;
    c.ensure(
        sig.len() == 256,
        "ps256-sign",
        format!("{}-byte signature", sig.len()),
    )?;
    c.ok(vk.verify(msg, &sig), "ps256-verify")?;
    // A non-empty random salt makes two signatures differ.
    let sig2 = c.ok(sk.sign(msg), "ps256-sign")?;
    c.ensure(
        sig != sig2,
        "ps256-salt",
        "PSS signatures are deterministic",
    )?;
    c.verify_fails(vk.verify(b"other", &sig), "ps256-wrong-msg")?;
    let mut bad = sig.clone();
    bad[100] ^= 0x01;
    c.verify_fails(vk.verify(msg, &bad), "ps256-tamper")?;
    c.verify_fails(vk.verify(msg, &sig[1..]), "ps256-short")?;
    c.verify_fails(vk.verify(msg, &[]), "ps256-empty")?;
    Ok(())
}

fn check_key_confusion(c: &Ctx) -> Check {
    let p = c.provider;
    let (es, ps) = (SignatureAlgorithm::Es256, SignatureAlgorithm::Ps256);
    let ec_spki = rfc6979_spki(false);
    c.rejects(
        p.verifying_key_from_spki_der(ps, &ec_spki),
        "confusion-ec-as-rsa",
    )?;
    c.rejects(
        p.verifying_key_from_spki_der(es, &hex(P384_SPKI)),
        "confusion-p384",
    )?;
    c.rejects(
        p.verifying_key_from_spki_der(es, &hex(ED25519_SPKI)),
        "confusion-ed25519",
    )?;
    c.rejects(
        p.verifying_key_from_spki_der(ps, &hex(ED25519_SPKI)),
        "confusion-ed25519",
    )?;
    c.rejects(
        p.signing_key_from_pkcs8_der(es, &hex(ED25519_PKCS8)),
        "confusion-ed25519",
    )?;
    c.rejects(
        p.signing_key_from_pkcs8_der(ps, &hex(ED25519_PKCS8)),
        "confusion-ed25519",
    )?;
    c.rejects(p.verifying_key_from_spki_der(es, &[]), "garbage-empty")?;
    c.rejects(
        p.verifying_key_from_spki_der(es, &[0x30, 0x03, 0x02, 0x01]),
        "garbage-truncated",
    )?;
    c.rejects(
        p.signing_key_from_pkcs8_der(es, b"not der"),
        "garbage-pkcs8",
    )?;

    let rsa_spki = c.ok(
        c.ok(p.generate_signing_key(ps), "confusion-setup")?
            .public_key_spki_der(),
        "confusion-setup",
    )?;
    c.rejects(
        p.verifying_key_from_spki_der(es, &rsa_spki),
        "confusion-rsa-as-ec",
    )?;
    let mut trailing = ec_spki;
    trailing.push(0);
    c.rejects(
        p.verifying_key_from_spki_der(es, &trailing),
        "garbage-trailing",
    )
}

fn signature_algorithms() -> Vec<SignatureAlgorithm> {
    vec![
        SignatureAlgorithm::Es256,
        SignatureAlgorithm::Ps256,
        #[cfg(feature = "pqc")]
        SignatureAlgorithm::MlDsa65,
        #[cfg(feature = "pqc")]
        SignatureAlgorithm::MlDsa87,
    ]
}

/// SHA-256 of the RFC 9881 / LAMPS `ML-DSA-{65,87}.pub` example SPKIs,
/// whose private key is the seed `00 01 .. 1f` (`ML-DSA-*-seed.priv`).
#[cfg(feature = "pqc")]
const ML_DSA_EXAMPLE_SPKI_SHA256: [(super::mldsa::MlDsaParameterSet, &str); 2] = [
    (
        super::mldsa::MlDsaParameterSet::MlDsa65,
        "b8b62131bfbe84433efb2273d7f5b87f7a22854a2cfd366fc2aead86d837c52d",
    ),
    (
        super::mldsa::MlDsaParameterSet::MlDsa87,
        "07e57c4f14dbad1267f621ec3777b4e2e6c4fbc4c22fbb87510ff8e0b3c6a642",
    ),
];

#[cfg(feature = "pqc")]
fn check_ml_dsa(c: &Ctx, set: super::mldsa::MlDsaParameterSet, kat_sha256: &str) -> Check {
    use super::mldsa::{MlDsaParameterSet, pkcs8};
    let p = c.provider;
    let ml = set.signature_algorithm();
    let name = set.name();
    let sig_len = set.signature_len();

    // Known answer: the LAMPS example seed expands to the published key.
    let seed: [u8; 32] = std::array::from_fn(|i| i as u8);
    let der = pkcs8(set, &seed);
    let kat = c.ok(p.signing_key_from_pkcs8_der(ml, &der), "mldsa-kat")?;
    c.ensure(kat.algorithm() == ml, "mldsa-kat", "wrong algorithm tag")?;
    let spki = c.ok(kat.public_key_spki_der(), "mldsa-kat")?;
    c.ensure(
        p.sha256(&spki).to_vec() == hex(kat_sha256),
        "mldsa-kat",
        format!("{name}: seed 00..1f does not expand to the RFC 9881 example public key"),
    )?;

    let sk = c.ok(p.generate_signing_key(ml), "mldsa-generate")?;
    c.ensure(
        sk.algorithm() == ml,
        "mldsa-generate",
        "wrong algorithm tag",
    )?;
    let spki = c.ok(sk.public_key_spki_der(), "mldsa-spki")?;
    let vk = c.ok(p.verifying_key_from_spki_der(ml, &spki), "mldsa-import")?;
    c.ensure(vk.algorithm() == ml, "mldsa-import", "wrong algorithm tag")?;
    c.ensure(
        c.ok(vk.spki_der(), "mldsa-spki")? == spki,
        "mldsa-spki",
        format!("{name}: SPKI round trip"),
    )?;

    let msg = b"cat-token conformance";
    let sig = c.ok(sk.sign(msg), "mldsa-sign")?;
    c.ensure(
        sig.len() == sig_len,
        "mldsa-sign",
        format!("{name}: {}-byte signature", sig.len()),
    )?;
    c.ok(vk.verify(msg, &sig), "mldsa-verify")?;
    c.verify_fails(vk.verify(b"cat-token conformancE", &sig), "mldsa-wrong-msg")?;
    // Flip a bit in each signature component: c~ (challenge), z, and the
    // hint encoding at the tail.
    for (check, at) in [
        ("mldsa-tamper-c", 0),
        ("mldsa-tamper-z", 1000),
        ("mldsa-tamper-h", sig_len - 1),
    ] {
        let mut bad = sig.clone();
        bad[at] ^= 0x01;
        c.verify_fails(vk.verify(msg, &bad), check)?;
    }
    c.verify_fails(vk.verify(msg, &sig[1..]), "mldsa-short")?;
    c.verify_fails(
        vk.verify(msg, &[sig.as_slice(), &[0]].concat()),
        "mldsa-long",
    )?;
    c.verify_fails(vk.verify(msg, &vec![0u8; sig_len]), "mldsa-zero")?;
    c.verify_fails(vk.verify(msg, &[]), "mldsa-empty")?;
    // A signature by a different key.
    let other = c.ok(kat.sign(msg), "mldsa-sign")?;
    c.verify_fails(vk.verify(msg, &other), "mldsa-wrong-key")?;

    // Key confusion and strict encodings.
    c.rejects(
        p.verifying_key_from_spki_der(ml, &rfc6979_spki(false)),
        "confusion-ec-as-mldsa",
    )?;
    c.rejects(
        p.verifying_key_from_spki_der(ml, &hex(ED25519_SPKI)),
        "confusion-ed25519-as-mldsa",
    )?;
    c.rejects(
        p.signing_key_from_pkcs8_der(ml, &hex(ED25519_PKCS8)),
        "confusion-ed25519-as-mldsa",
    )?;
    c.rejects(
        p.verifying_key_from_spki_der(SignatureAlgorithm::Es256, &spki),
        "confusion-mldsa-as-ec",
    )?;
    c.rejects(
        p.verifying_key_from_spki_der(SignatureAlgorithm::Ps256, &spki),
        "confusion-mldsa-as-rsa",
    )?;
    c.rejects(
        p.signing_key_from_pkcs8_der(SignatureAlgorithm::Es256, &der),
        "confusion-mldsa-as-ec",
    )?;
    // A key of one parameter set is never accepted as another.
    for other in [MlDsaParameterSet::MlDsa65, MlDsaParameterSet::MlDsa87] {
        if other == set {
            continue;
        }
        c.rejects(
            p.verifying_key_from_spki_der(other.signature_algorithm(), &spki),
            "confusion-mldsa-parameter-set",
        )?;
        c.rejects(
            p.signing_key_from_pkcs8_der(other.signature_algorithm(), &der),
            "confusion-mldsa-parameter-set",
        )?;
    }
    let mut trailing = spki.clone();
    trailing.push(0);
    c.rejects(
        p.verifying_key_from_spki_der(ml, &trailing),
        "mldsa-spki-trailing",
    )?;
    c.rejects(
        p.verifying_key_from_spki_der(ml, &spki[..spki.len() - 1]),
        "mldsa-spki-truncated",
    )?;
    let mut trailing = der.to_vec();
    trailing.push(0);
    c.rejects(
        p.signing_key_from_pkcs8_der(ml, &trailing),
        "mldsa-pkcs8-trailing",
    )?;
    c.rejects(
        p.signing_key_from_pkcs8_der(ml, &der[..der.len() - 1]),
        "mldsa-pkcs8-truncated",
    )
}

/// Check that `a` and `b` interoperate: signatures made by one verify under
/// the other, and AEAD/HMAC outputs agree, in both directions.
pub fn check_interop(
    a: &'static dyn CryptoProvider,
    b: &'static dyn CryptoProvider,
) -> Result<(), ConformanceFailure> {
    for (signer, verifier) in [(a, b), (b, a)] {
        let c = Ctx { provider: signer };
        let msg = b"interop";
        for alg in signature_algorithms() {
            let sk = c.ok(signer.generate_signing_key(alg), "interop-generate")?;
            let spki = c.ok(sk.public_key_spki_der(), "interop-spki")?;
            let vk = c.ok(
                verifier.verifying_key_from_spki_der(alg, &spki),
                "interop-import",
            )?;
            let sig = c.ok(sk.sign(msg), "interop-sign")?;
            vk.verify(msg, &sig).map_err(|e| {
                c.fail(
                    "interop-verify",
                    format!(
                        "{alg:?} from {} rejected by {}: {e}",
                        signer.name(),
                        verifier.name()
                    ),
                )
            })?;
        }
        let key = [7u8; 32];
        let iv = [9u8; 12];
        let sealed = c.ok(
            signer.aead_seal(AeadAlgorithm::Aes256Gcm, &key, &iv, b"aad", b"payload"),
            "interop-aead",
        )?;
        let opened = c.ok(
            verifier.aead_open(AeadAlgorithm::Aes256Gcm, &key, &iv, b"aad", &sealed),
            "interop-aead",
        )?;
        c.ensure(opened == b"payload", "interop-aead", "plaintext mismatch")?;
        let (nonce, sealed) = c.ok(
            signer.aead_seal_random_nonce(AeadAlgorithm::Aes128Gcm, &key[..16], b"aad", b"payload"),
            "interop-aead",
        )?;
        let opened = c.ok(
            verifier.aead_open(
                AeadAlgorithm::Aes128Gcm,
                &key[..16],
                &nonce,
                b"aad",
                &sealed,
            ),
            "interop-aead",
        )?;
        c.ensure(opened == b"payload", "interop-aead", "plaintext mismatch")?;
    }
    let c = Ctx { provider: a };
    let ha = c.ok(a.hmac_sha256(b"k", b"m"), "interop-hmac")?;
    let hb = c.ok(b.hmac_sha256(b"k", b"m"), "interop-hmac")?;
    c.ensure(ha == hb, "interop-hmac", "HMAC outputs differ")
}
