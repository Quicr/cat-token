// SPDX-FileCopyrightText: Copyright (c) 2022 Quicr
// SPDX-License-Identifier: BSD-2-Clause
//
// CryptoProvider contract, interop and crate-level policy, run against
// every provider compiled into this build (RustCrypto always; BoringSSL
// with `--features boringssl`).

use cat_token::crypto::{
    self, AeadAlgorithm, CryptoProvider, MAX_RSA_KEY_SIZE, MIN_RSA_KEY_SIZE, RUST_CRYPTO,
    SignatureAlgorithm, conformance,
};
use cat_token::*;
use p256::pkcs8::{EncodePrivateKey, EncodePublicKey, LineEnding};

fn providers() -> Vec<&'static dyn CryptoProvider> {
    #[allow(unused_mut)]
    let mut v: Vec<&'static dyn CryptoProvider> = vec![&RUST_CRYPTO];
    #[cfg(feature = "boringssl")]
    v.push(&crypto::BORINGSSL);
    // A `fips` build refuses keys bound to non-FIPS providers.
    v.retain(|p| !cat_token::crypto::FIPS_ENFORCED || p.fips_mode());
    v
}

/// Every ordered (issuer, verifier) provider pair, including self-pairs.
fn pairs() -> Vec<(&'static dyn CryptoProvider, &'static dyn CryptoProvider)> {
    let ps = providers();
    ps.iter()
        .flat_map(|a| ps.iter().map(move |b| (*a, *b)))
        .collect()
}

#[test]
fn conformance_suite_passes_for_every_provider() {
    for p in providers() {
        conformance::check_provider(p).unwrap_or_else(|e| panic!("{e}"));
    }
}

#[test]
fn providers_interoperate() {
    for (a, b) in pairs() {
        conformance::check_interop(a, b).unwrap_or_else(|e| panic!("{e}"));
    }
}

#[test]
fn builtin_default_matches_feature_selection() {
    let expected = if cfg!(feature = "boringssl") {
        "boringssl"
    } else {
        "rustcrypto"
    };
    assert_eq!(crypto::builtin_provider().name(), expected);
    assert_eq!(crypto::default_provider().name(), expected);
    assert_eq!(
        Es256Algorithm::new_with_key_pair().unwrap().provider_name(),
        expected
    );
    assert_eq!(HmacSha256Algorithm::new(b"k").provider_name(), expected);
}

#[test]
fn install_default_after_first_use_is_refused() {
    // Resolve the default first so this test is independent of ordering.
    let current = crypto::default_provider().name();
    // The built-in provider passes the `fips` policy check, so the refusal
    // here is the freeze, not the policy.
    let err = crypto::install_default(crypto::builtin_provider()).unwrap_err();
    assert!(
        err.to_string().contains(current),
        "error should name the fixed provider: {err}"
    );
    assert_eq!(crypto::default_provider().name(), current);
}

#[test]
fn keys_stay_bound_to_their_provider() {
    for p in providers() {
        let es = Es256Algorithm::generate_with_provider(p).unwrap();
        assert_eq!(es.provider_name(), p.name());
        let hm = HmacSha256Algorithm::new_with_provider(b"key", p);
        assert_eq!(hm.provider_name(), p.name());
    }
}

// --- ES256 policy (crate layer, identical for every provider) ---

#[test]
fn es256_wrong_length_signature_is_verification_failure() {
    for p in providers() {
        let alg = Es256Algorithm::generate_with_provider(p).unwrap();
        let sig = alg.sign(b"m").unwrap();
        for bad in [&sig[..63], &[sig.as_slice(), &[0u8]].concat()[..], &[][..]] {
            assert!(
                matches!(
                    alg.verify(b"m", bad),
                    Err(CatError::SignatureVerificationFailed)
                ),
                "[{}] {}-byte signature",
                p.name(),
                bad.len()
            );
        }
    }
}

#[test]
fn es256_from_key_pair_rejects_mismatched_halves() {
    let a = p256::ecdsa::SigningKey::random(&mut p256::elliptic_curve::rand_core::OsRng);
    let b = p256::ecdsa::SigningKey::random(&mut p256::elliptic_curve::rand_core::OsRng);
    assert!(Es256Algorithm::from_key_pair(a.clone(), *b.verifying_key()).is_err());
    assert!(Es256Algorithm::from_key_pair(a.clone(), *a.verifying_key()).is_ok());
}

#[test]
fn es256_pem_round_trip_and_label_enforcement() {
    let sk = p256::ecdsa::SigningKey::random(&mut p256::elliptic_curve::rand_core::OsRng);
    let priv_pem = sk.to_pkcs8_pem(LineEnding::LF).unwrap();
    let pub_pem = sk
        .verifying_key()
        .to_public_key_pem(LineEnding::LF)
        .unwrap();

    let signer = Es256Algorithm::from_private_key_pem(&priv_pem).unwrap();
    let verifier = Es256Algorithm::from_public_key_pem(&pub_pem).unwrap();
    let sig = signer.sign(b"pem").unwrap();
    verifier.verify(b"pem", &sig).unwrap();

    // Each loader accepts only its own PEM label.
    assert!(Es256Algorithm::from_public_key_pem(&priv_pem).is_err());
    assert!(Es256Algorithm::from_private_key_pem(&pub_pem).is_err());
    assert!(Ps256Algorithm::from_private_key_pem(&priv_pem).is_err());
}

#[test]
fn verify_only_keys_cannot_sign() {
    for p in providers() {
        let full = Es256Algorithm::generate_with_provider(p).unwrap();
        let spki = full.verifying_key().to_public_key_der().unwrap();
        let vo = Es256Algorithm::from_public_key_der_with_provider(spki.as_bytes(), p).unwrap();
        assert!(matches!(
            vo.sign(b"m"),
            Err(CatError::KeyOperationFailed(_))
        ));
    }
}

// --- PS256 policy ---

// 1024-bit RSA public key: below MIN_RSA_KEY_SIZE on every provider.
const RSA1024_SPKI: &str = "30819f300d06092a864886f70d010101050003818d0030818902818100aa76475ec090f6ab4618626115f65f887fdb8211eafbf7870b58dd366ed2490fca55de2d9dd4e711ff9441e6fee11d7a52282f5a15078e86c86f291e5596b6ca6bfcb9314b0fac53035875eb778308517baddd7217f0ea8fc78660cf3215876c9d0147533713674cbb252cf515729733a9735a3df45836c526efb8ead85b6fbd0203010001";

#[test]
fn ps256_rejects_undersized_rsa_keys_on_every_provider() {
    let der = hex::decode(RSA1024_SPKI).unwrap();
    for p in providers() {
        let err = Ps256Algorithm::from_public_key_der_with_provider(&der, p)
            .err()
            .unwrap_or_else(|| panic!("[{}] accepted a 1024-bit key", p.name()));
        assert!(err.to_string().contains("outside allowed range"), "{err}");
    }
}

#[test]
fn ps256_rejects_undersized_private_keys() {
    let small = rsa::RsaPrivateKey::new(&mut p256::elliptic_curve::rand_core::OsRng, 1024).unwrap();
    let der = small.to_pkcs8_der().unwrap();
    for p in providers() {
        assert!(
            Ps256Algorithm::from_private_key_der_with_provider(der.as_bytes(), p).is_err(),
            "[{}] loaded a 1024-bit signing key",
            p.name()
        );
    }
}

#[test]
fn rsa_size_bounds_are_2048_to_4096_bits() {
    assert_eq!(MIN_RSA_KEY_SIZE * 8, 2048);
    assert_eq!(MAX_RSA_KEY_SIZE * 8, 4096);
}

#[test]
fn ps256_private_key_der_round_trip_across_providers() {
    let key = rsa::RsaPrivateKey::new(&mut p256::elliptic_curve::rand_core::OsRng, 2048).unwrap();
    let der = key.to_pkcs8_der().unwrap();
    let pub_der = key.to_public_key().to_public_key_der().unwrap();
    for (a, b) in pairs() {
        let signer = Ps256Algorithm::from_private_key_der_with_provider(der.as_bytes(), a).unwrap();
        let verifier =
            Ps256Algorithm::from_public_key_der_with_provider(pub_der.as_bytes(), b).unwrap();
        let sig = signer.sign(b"pss").unwrap();
        verifier.verify(b"pss", &sig).unwrap();
        assert!(matches!(
            verifier.verify(b"pss", &sig[..255]),
            Err(CatError::SignatureVerificationFailed)
        ));
    }
}

// --- HMAC policy ---

#[test]
fn hmac_rejects_truncated_and_extended_tags() {
    for p in providers() {
        let alg = HmacSha256Algorithm::new_with_provider(b"0123456789abcdef0123456789abcdef", p);
        let tag = alg.sign(b"m").unwrap();
        assert_eq!(tag.len(), 32);
        alg.verify(b"m", &tag).unwrap();
        for bad in [
            &tag[..16],
            &tag[..31],
            &[tag.as_slice(), &[0]].concat()[..],
            &[][..],
        ] {
            assert!(matches!(
                alg.verify(b"m", bad),
                Err(CatError::SignatureVerificationFailed)
            ));
        }
    }
}

#[test]
fn hmac_tags_agree_across_providers() {
    let key = HmacSha256Algorithm::generate_key().unwrap();
    for (a, b) in pairs() {
        let tag = HmacSha256Algorithm::new_with_provider(key.as_bytes(), a)
            .sign(b"x")
            .unwrap();
        HmacSha256Algorithm::new_with_provider(key.as_bytes(), b)
            .verify(b"x", &tag)
            .unwrap();
    }
}

// --- AEAD contract details not covered by the KAT suite ---

#[test]
fn aead_constants_match_rfc_9053() {
    assert_eq!(AeadAlgorithm::Aes128Gcm.key_len(), 16);
    assert_eq!(AeadAlgorithm::Aes256Gcm.key_len(), 32);
    for a in [AeadAlgorithm::Aes128Gcm, AeadAlgorithm::Aes256Gcm] {
        assert_eq!(a.nonce_len(), 12);
        assert_eq!(a.tag_len(), 16);
    }
    assert_eq!(SignatureAlgorithm::Es256.cose_id(), ALG_ES256);
    assert_eq!(SignatureAlgorithm::Ps256.cose_id(), ALG_PS256);
}

#[test]
fn der_framing_check() {
    use crypto::is_single_der_sequence as ok;
    assert!(ok(&[0x30, 0x00]));
    assert!(ok(&[0x30, 0x01, 0x05]));
    assert!(!ok(&[0x30, 0x01, 0x05, 0x00]), "trailing byte");
    assert!(!ok(&[0x30, 0x02, 0x05]), "truncated");
    assert!(!ok(&[0x31, 0x00]), "not a SEQUENCE");
    assert!(
        !ok(&[0x30, 0x81, 0x05, 0, 0, 0, 0, 0]),
        "non-minimal long form"
    );
    assert!(!ok(&[0x30, 0x80]), "indefinite length");
    assert!(!ok(&[0x30, 0x85, 1, 0, 0, 0, 0]), "length octets > 4");
    assert!(!ok(&[0x30, 0x82, 0x00, 0x80]), "leading zero length octet");
    assert!(!ok(&[]));
    let mut long = vec![0x30, 0x81, 0x80];
    long.extend(std::iter::repeat_n(0u8, 0x80));
    assert!(ok(&long));
    long.push(0);
    assert!(!ok(&long));
}
