// SPDX-FileCopyrightText: Copyright (c) 2022 Quicr
// SPDX-License-Identifier: BSD-2-Clause
//
// ML-DSA-65 (`pqc` feature): key handling, policy, and issuer -> relay
// flows across every (issuer provider, relay provider) pair in this build.

#![cfg(all(feature = "pqc", feature = "moqt"))]

use cat_token::crypto::mldsa::{
    ML_DSA_65_PUBLIC_KEY_BYTES, ML_DSA_65_SIGNATURE_BYTES, ml_dsa_65_pkcs8,
};
use cat_token::crypto::{ALG_ML_DSA_65, CryptoProvider, MlDsa65Algorithm, RUST_CRYPTO};
use cat_token::dpop::generate_jti;
use cat_token::moqt::{MoqtScopeBuilder, MoqtValidator, RelayRequestContext};
use cat_token::pipeline::AdmissionPolicy;
use cat_token::*;
use chrono::{Duration, Utc};
use sha2::{Digest, Sha256};

const ISS: &str = "https://auth.example.com";
const AUD: &str = "moqt-relay.example.com";
const NS: &[u8] = b"live.sports.example.com";

/// RFC 9881 / LAMPS `ML-DSA-65-seed.priv`: seed 00 01 .. 1f.
const LAMPS_SEED_PEM: &str = "-----BEGIN PRIVATE KEY-----
MDQCAQAwCwYJYIZIAWUDBAMSBCKAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZ
GhscHR4f
-----END PRIVATE KEY-----
";
/// SHA-256 of the matching LAMPS `ML-DSA-65.pub` SPKI.
const LAMPS_SPKI_SHA256: &str = "b8b62131bfbe84433efb2273d7f5b87f7a22854a2cfd366fc2aead86d837c52d";

fn providers() -> Vec<&'static dyn CryptoProvider> {
    #[allow(unused_mut)]
    let mut v: Vec<&'static dyn CryptoProvider> = vec![&RUST_CRYPTO];
    #[cfg(feature = "boringssl")]
    v.push(&cat_token::crypto::BORINGSSL);
    v
}

fn pairs() -> Vec<(&'static dyn CryptoProvider, &'static dyn CryptoProvider)> {
    let ps = providers();
    ps.iter()
        .flat_map(|a| ps.iter().map(move |b| (*a, *b)))
        .collect()
}

fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

fn publisher_token() -> CatToken {
    let now = Utc::now();
    CatToken::new()
        .with_issuer(ISS)
        .with_single_audience(AUD)
        .with_issued_at(now)
        .with_expiration(now + Duration::hours(1))
        .with_cwt_id(generate_jti())
        .with_moqt_scope(
            MoqtScopeBuilder::new()
                .publisher()
                .namespace_exact(NS)
                .track_prefix(b"/football/")
                .build(),
        )
}

fn token_validator() -> CatTokenValidator {
    CatTokenValidator::for_expected_issuers([ISS])
        .with_expected_audiences(vec![AUD.to_string()])
        .dangerously_allow_unencrypted_privacy_claims()
}

fn publish() -> RelayRequestContext {
    RelayRequestContext::new(
        AUD,
        MoqtAction::Publish,
        vec![NS.to_vec()],
        b"/football/m1".to_vec(),
    )
}

fn relay_authorize(wire: &[u8], key: &dyn CryptographicAlgorithm) -> Result<(), CatError> {
    let validated = Decoder::with_algorithm(key)
        .decode(wire)?
        .validate(&token_validator())?;
    MoqtValidator::new()
        .authorize(&validated, &publish())
        .map(|_| ())
}

#[test]
fn lamps_example_key_loads_on_every_provider() {
    for p in providers() {
        let pem = LAMPS_SEED_PEM;
        let der = ml_dsa_65_pkcs8(&std::array::from_fn(|i| i as u8));
        let from_pem = MlDsa65Algorithm::from_private_key_pem(pem).unwrap();
        let from_der = MlDsa65Algorithm::from_private_key_der_with_provider(&der, p).unwrap();
        assert_eq!(sha256_hex(&from_der.public_key_der()), LAMPS_SPKI_SHA256);
        assert_eq!(from_pem.public_key_bytes(), from_der.public_key_bytes());
        assert_eq!(from_der.provider_name(), p.name());
    }
}

#[test]
fn rustcrypto_signatures_are_deterministic_and_pinned() {
    // FIPS 204 deterministic variant: fixed key + message => fixed bytes.
    // Pins the RustCrypto output so a backend or dependency change that
    // alters signatures is caught; BoringSSL signs hedged and is checked
    // for verification only.
    let der = ml_dsa_65_pkcs8(&std::array::from_fn(|i| i as u8));
    let key = MlDsa65Algorithm::from_private_key_der_with_provider(&der, &RUST_CRYPTO).unwrap();
    let sig = key.sign(b"cat-token ML-DSA-65").unwrap();
    assert_eq!(sig, key.sign(b"cat-token ML-DSA-65").unwrap());
    assert_eq!(
        sha256_hex(&sig),
        "17cb23fd4b36589aa911401fe97589d29beb3ba44da81a61223a1cad52185c7c",
        "RustCrypto ML-DSA-65 deterministic signature changed"
    );
    for p in providers() {
        let v =
            MlDsa65Algorithm::from_public_key_der_with_provider(&key.public_key_der(), p).unwrap();
        v.verify(b"cat-token ML-DSA-65", &sig).unwrap();
    }
}

#[test]
fn issue_and_authorize_across_providers() {
    for (iss_p, relay_p) in pairs() {
        let label = format!("ML-DSA-65 {} -> {}", iss_p.name(), relay_p.name());
        let issuer = MlDsa65Algorithm::generate_with_provider(iss_p).unwrap();
        let relay =
            MlDsa65Algorithm::from_public_key_der_with_provider(&issuer.public_key_der(), relay_p)
                .unwrap();
        assert_eq!(relay.algorithm_id(), ALG_ML_DSA_65);

        let wire = encode_token(&publisher_token(), &issuer).unwrap();
        // Signature dominates the size; still far under the 16 KiB cap.
        assert!(
            wire.len() > ML_DSA_65_SIGNATURE_BYTES && wire.len() < 4096,
            "{label}: {} bytes",
            wire.len()
        );
        relay_authorize(&wire, &relay).unwrap_or_else(|e| panic!("{label}: rejected: {e}"));

        // Flip one bit in the header, the payload, and the signature.
        for i in [4, wire.len() / 4, wire.len() - 1] {
            let mut t = wire.clone();
            t[i] ^= 0x01;
            assert!(
                relay_authorize(&t, &relay).is_err(),
                "{label}: tampered byte {i} accepted"
            );
        }
    }
}

#[test]
fn wrong_key_is_rejected() {
    for (iss_p, relay_p) in pairs() {
        let issuer = MlDsa65Algorithm::generate_with_provider(iss_p).unwrap();
        let other = MlDsa65Algorithm::generate_with_provider(relay_p).unwrap();
        let wire = encode_token(&publisher_token(), &issuer).unwrap();
        let err = relay_authorize(&wire, &other).unwrap_err();
        assert!(
            matches!(err, CatError::SignatureVerificationFailed),
            "{err}"
        );
    }
}

#[test]
fn algorithm_confusion_is_rejected() {
    for (iss_p, relay_p) in pairs() {
        let ml = MlDsa65Algorithm::generate_with_provider(iss_p).unwrap();
        let es = Es256Algorithm::generate_with_provider(relay_p).unwrap();
        let ml_wire = encode_token(&publisher_token(), &ml).unwrap();
        let es_wire = encode_token(&publisher_token(), &es).unwrap();
        assert!(Decoder::with_algorithm(&es).decode(&ml_wire).is_err());
        assert!(Decoder::with_algorithm(&ml).decode(&es_wire).is_err());
    }
}

#[test]
fn admission_policy_can_exclude_ml_dsa() {
    let key = MlDsa65Algorithm::new_with_key_pair().unwrap();
    let wire = encode_token(&publisher_token(), &key).unwrap();

    let classical_only = AdmissionPolicy::new().with_allowed_algorithms(vec![ALG_ES256]);
    let err = Decoder::with_algorithm(&key)
        .admission(&classical_only)
        .decode(&wire)
        .unwrap_err();
    assert!(matches!(err, CatError::AlgorithmNotAllowed { found, .. } if found == ALG_ML_DSA_65));

    let pq = AdmissionPolicy::new().with_allowed_algorithms(vec![ALG_ML_DSA_65]);
    Decoder::with_algorithm(&key)
        .admission(&pq)
        .decode(&wire)
        .unwrap();
}

#[test]
fn resolver_pinned_issuer_flow() {
    let issuer = MlDsa65Algorithm::new_with_key_pair().unwrap();
    let relay = MlDsa65Algorithm::from_public_key_bytes(issuer.public_key_bytes()).unwrap();
    let resolver = SingleKeyResolver::new(relay, ISS);
    let wire = encode_token(&publisher_token(), &issuer).unwrap();
    Decoder::with_resolver(&resolver)
        .decode(&wire)
        .unwrap()
        .validate(&token_validator())
        .unwrap();
}

#[test]
fn policy_rejects_bad_lengths_and_encodings() {
    let key = MlDsa65Algorithm::new_with_key_pair().unwrap();
    let sig = key.sign(b"m").unwrap();
    assert_eq!(sig.len(), ML_DSA_65_SIGNATURE_BYTES);
    key.verify(b"m", &sig).unwrap();
    for bad in [
        &sig[..sig.len() - 1],
        &[sig.as_slice(), &[0]].concat(),
        &[][..],
    ] {
        assert!(matches!(
            key.verify(b"m", bad),
            Err(CatError::SignatureVerificationFailed)
        ));
    }

    let raw = key.public_key_bytes();
    assert_eq!(raw.len(), ML_DSA_65_PUBLIC_KEY_BYTES);
    assert!(MlDsa65Algorithm::from_public_key_bytes(&raw[1..]).is_err());
    assert!(MlDsa65Algorithm::from_public_key_bytes(&[raw.as_slice(), &[0]].concat()).is_err());

    let mut spki = key.public_key_der();
    spki.push(0);
    assert!(MlDsa65Algorithm::from_public_key_der(&spki).is_err());

    // Classical keys are not ML-DSA keys, and vice versa.
    let es = Es256Algorithm::new_with_key_pair().unwrap();
    let es_spki = p256::pkcs8::EncodePublicKey::to_public_key_der(es.verifying_key()).unwrap();
    assert!(MlDsa65Algorithm::from_public_key_der(es_spki.as_bytes()).is_err());
    assert!(Es256Algorithm::from_public_key_der(&key.public_key_der()).is_err());
    assert!(Ps256Algorithm::from_public_key_der(&key.public_key_der()).is_err());

    // PEM label is enforced.
    let wrong_label = LAMPS_SEED_PEM.replace("PRIVATE KEY", "EC PRIVATE KEY");
    assert!(MlDsa65Algorithm::from_private_key_pem(&wrong_label).is_err());

    // Verify-only keys cannot sign.
    let verifier = MlDsa65Algorithm::from_public_key_bytes(raw).unwrap();
    assert!(verifier.sign(b"m").is_err());
}
