// SPDX-FileCopyrightText: Copyright (c) 2022 Quicr
// SPDX-License-Identifier: BSD-2-Clause
//
// FIPS-mode policy (`--features fips`) and the pieces it relies on that run
// in every build: provider-generated AEAD nonces and RNG-backed JTIs.
// Nothing here calls `install_default` successfully, so the tests can share
// one process.

use cat_token::crypto::{self, CryptoProvider, FIPS_ENFORCED, RUST_CRYPTO};
use cat_token::encrypt::{EncryptionAlgorithm, cose_decrypt0, cose_encrypt0};
use cat_token::*;

#[test]
fn fips_enforced_tracks_the_feature() {
    assert_eq!(FIPS_ENFORCED, cfg!(feature = "fips"));
    assert!(!RUST_CRYPTO.fips_mode());
    #[cfg(feature = "boringssl")]
    assert_eq!(crypto::BORINGSSL.fips_mode(), FIPS_ENFORCED);
}

#[test]
fn require_fips_mode_matches_the_build() {
    let r = crypto::require_fips_mode();
    if FIPS_ENFORCED {
        r.unwrap();
        assert!(crypto::default_provider().fips_mode());
        assert_eq!(crypto::default_provider().name(), "boringssl");
    } else {
        assert!(
            r.unwrap_err()
                .to_string()
                .contains("without the `fips` feature")
        );
    }
}

#[test]
fn generate_jti_is_a_random_v4_uuid() {
    let a = generate_jti();
    let b = generate_jti();
    assert_ne!(a, b);
    for jti in [&a, &b] {
        let parts: Vec<&str> = jti.split('-').collect();
        assert_eq!(
            parts.iter().map(|p| p.len()).collect::<Vec<_>>(),
            [8, 4, 4, 4, 12],
            "{jti}"
        );
        assert!(jti.bytes().all(|c| c == b'-' || c.is_ascii_hexdigit()));
        assert!(!jti.bytes().any(|c| c.is_ascii_uppercase()));
        assert_eq!(&parts[2][..1], "4", "version nibble in {jti}");
        assert!("89ab".contains(&parts[3][..1]), "variant nibble in {jti}");
    }
}

#[test]
fn encrypt0_uses_a_fresh_nonce_and_round_trips() {
    for (alg, key) in [
        (EncryptionAlgorithm::A128Gcm, vec![3u8; 16]),
        (EncryptionAlgorithm::A256Gcm, vec![4u8; 32]),
    ] {
        let a = cose_encrypt0(b"token bytes", &key, &alg).unwrap();
        let b = cose_encrypt0(b"token bytes", &key, &alg).unwrap();
        assert_ne!(a, b, "two encryptions must not share a nonce");
        assert_eq!(cose_decrypt0(&a, &key).unwrap(), b"token bytes");
        assert_eq!(cose_decrypt0(&b, &key).unwrap(), b"token bytes");
        assert!(cose_encrypt0(b"x", &key[1..], &alg).is_err());
    }
}

#[test]
fn hmac_key_length_floor_applies_only_with_fips() {
    let short = HmacSha256Algorithm::new(&[1u8; crypto::FIPS_MIN_HMAC_KEY_BYTES - 1]);
    let ok = HmacSha256Algorithm::new(&[1u8; crypto::FIPS_MIN_HMAC_KEY_BYTES]);
    let tag = ok.sign(b"m").unwrap();
    ok.verify(b"m", &tag).unwrap();
    if FIPS_ENFORCED {
        assert!(short.sign(b"m").unwrap_err().to_string().contains("FIPS"));
        assert!(short.verify(b"m", &tag).is_err());
    } else {
        let tag = short.sign(b"m").unwrap();
        short.verify(b"m", &tag).unwrap();
    }
}

#[cfg(feature = "fips")]
mod fips_only {
    use super::*;

    fn is_policy_error<T>(r: Result<T, CatError>) -> bool {
        matches!(r, Err(e) if e.to_string().contains("not in FIPS mode"))
    }

    #[test]
    fn non_fips_providers_are_refused_everywhere() {
        assert!(is_policy_error(crypto::install_default(&RUST_CRYPTO)));

        assert!(is_policy_error(Es256Algorithm::generate_with_provider(
            &RUST_CRYPTO
        )));
        assert!(is_policy_error(Ps256Algorithm::generate_with_provider(
            &RUST_CRYPTO
        )));

        // Import paths, with keys minted on the FIPS provider.
        let es = Es256Algorithm::new_with_key_pair().unwrap();
        let spki = p256::pkcs8::EncodePublicKey::to_public_key_der(es.verifying_key()).unwrap();
        assert!(is_policy_error(
            Es256Algorithm::from_public_key_der_with_provider(spki.as_bytes(), &RUST_CRYPTO)
        ));
        let pkcs8 = p256::pkcs8::EncodePrivateKey::to_pkcs8_der(
            &p256::ecdsa::SigningKey::from_slice(&[7u8; 32]).unwrap(),
        )
        .unwrap();
        assert!(is_policy_error(
            Es256Algorithm::from_private_key_der_with_provider(pkcs8.as_bytes(), &RUST_CRYPTO)
        ));
        let ps = Ps256Algorithm::new_with_key_pair().unwrap();
        let rsa_spki = rsa::pkcs8::EncodePublicKey::to_public_key_der(ps.public_key()).unwrap();
        assert!(is_policy_error(
            Ps256Algorithm::from_public_key_der_with_provider(rsa_spki.as_bytes(), &RUST_CRYPTO)
        ));

        // HMAC constructors are infallible, so the refusal is per call.
        let hm = HmacSha256Algorithm::new_with_provider(&[1u8; 32], &RUST_CRYPTO);
        assert!(is_policy_error(hm.sign(b"m")));
        assert!(is_policy_error(hm.verify(b"m", &[0u8; 32])));
    }

    #[cfg(feature = "pqc")]
    #[test]
    fn ml_dsa_on_a_non_fips_provider_is_refused() {
        assert!(is_policy_error(
            crypto::MlDsa65Algorithm::generate_with_provider(&RUST_CRYPTO)
        ));
        assert!(is_policy_error(
            crypto::MlDsa87Algorithm::generate_with_provider(&RUST_CRYPTO)
        ));
        let k = crypto::MlDsa65Algorithm::new_with_key_pair().unwrap();
        assert_eq!(k.provider_name(), "boringssl");
    }

    #[test]
    fn default_keys_run_on_boringssl_in_fips_mode() {
        let es = Es256Algorithm::new_with_key_pair().unwrap();
        assert_eq!(es.provider_name(), "boringssl");
        let token = CatToken::new()
            .with_issuer("iss")
            .with_cwt_id(generate_jti());
        let wire = encode_token(&token, &es).unwrap();
        Decoder::with_algorithm(&es).decode(&wire).unwrap();
    }
}
