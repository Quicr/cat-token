// SPDX-FileCopyrightText: Copyright (c) 2022 Quicr
// SPDX-License-Identifier: BSD-2-Clause
//
// End-to-end issuer -> relay flows across every (issuer provider, relay
// provider) pair compiled into this build. A token minted on one backend
// must authorize on the other, and every tamper must be rejected on both.

#![cfg(feature = "moqt")]

#[cfg(feature = "boringssl")]
use cat_token::crypto;
use cat_token::crypto::{CryptoProvider, RUST_CRYPTO};
use cat_token::dpop::{DpopProof, compute_access_token_hash, generate_jti};
use cat_token::jwk::Jwk;
use cat_token::moqt::{MoqtScopeBuilder, MoqtValidator, RelayRequestContext};
use cat_token::*;
use chrono::{Duration, Utc};
use p256::pkcs8::EncodePublicKey;

const ISS: &str = "https://auth.example.com";
const AUD: &str = "moqt-relay.example.com";
const NS: &[u8] = b"live.sports.example.com";

fn providers() -> Vec<&'static dyn CryptoProvider> {
    #[allow(unused_mut)]
    let mut v: Vec<&'static dyn CryptoProvider> = vec![&RUST_CRYPTO];
    #[cfg(feature = "boringssl")]
    v.push(&crypto::BORINGSSL);
    // A `fips` build refuses keys bound to non-FIPS providers.
    v.retain(|p| !cat_token::crypto::FIPS_ENFORCED || p.fips_mode());
    v
}

fn pairs() -> Vec<(&'static dyn CryptoProvider, &'static dyn CryptoProvider)> {
    let ps = providers();
    ps.iter()
        .flat_map(|a| ps.iter().map(move |b| (*a, *b)))
        .collect()
}

fn publisher_token() -> CatToken {
    let now = Utc::now();
    CatToken::new()
        .with_issuer(ISS)
        .with_single_audience(AUD)
        .with_subject("broadcaster-1")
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

fn request(action: MoqtAction, track: &[u8]) -> RelayRequestContext {
    RelayRequestContext::new(AUD, action, vec![NS.to_vec()], track.to_vec())
}

/// Relay side: resolve the key through a pinned-issuer resolver, verify,
/// validate claims, and authorize the MoQT request.
fn relay_authorize(
    wire: &[u8],
    key: &dyn CryptographicAlgorithm,
    ctx: &RelayRequestContext,
) -> Result<(), CatError> {
    let validated = Decoder::with_algorithm(key)
        .decode(wire)?
        .validate(&token_validator())?;
    MoqtValidator::new().authorize(&validated, ctx).map(|_| ())
}

/// Issue with `issuer_key`, then run the accept and reject cases against
/// `relay_key`.
fn exercise(
    label: &str,
    issuer_key: &dyn CryptographicAlgorithm,
    relay_key: &dyn CryptographicAlgorithm,
) {
    let wire = encode_token(&publisher_token(), issuer_key).unwrap();

    relay_authorize(
        &wire,
        relay_key,
        &request(MoqtAction::Publish, b"/football/m1"),
    )
    .unwrap_or_else(|e| panic!("{label}: valid publish rejected: {e}"));

    // Scope still enforced after a cross-provider verify.
    assert!(
        relay_authorize(
            &wire,
            relay_key,
            &request(MoqtAction::Subscribe, b"/football/m1")
        )
        .is_err(),
        "{label}: out-of-scope action authorized"
    );

    // Flip one bit in every region of the COSE envelope.
    for i in [4, wire.len() / 2, wire.len() - 1] {
        let mut t = wire.clone();
        t[i] ^= 0x01;
        assert!(
            relay_authorize(
                &t,
                relay_key,
                &request(MoqtAction::Publish, b"/football/m1")
            )
            .is_err(),
            "{label}: tampered byte {i} accepted"
        );
    }
}

#[test]
fn es256_issue_and_authorize_across_providers() {
    for (iss_p, relay_p) in pairs() {
        let issuer = Es256Algorithm::generate_with_provider(iss_p).unwrap();
        let spki = issuer.verifying_key().to_public_key_der().unwrap();
        let relay =
            Es256Algorithm::from_public_key_der_with_provider(spki.as_bytes(), relay_p).unwrap();
        exercise(
            &format!("ES256 {} -> {}", iss_p.name(), relay_p.name()),
            &issuer,
            &relay,
        );
    }
}

#[test]
fn ps256_issue_and_authorize_across_providers() {
    for (iss_p, relay_p) in pairs() {
        let issuer = Ps256Algorithm::generate_with_provider(iss_p).unwrap();
        let spki = issuer.public_key().to_public_key_der().unwrap();
        let relay =
            Ps256Algorithm::from_public_key_der_with_provider(spki.as_bytes(), relay_p).unwrap();
        exercise(
            &format!("PS256 {} -> {}", iss_p.name(), relay_p.name()),
            &issuer,
            &relay,
        );
    }
}

#[test]
fn hmac_issue_and_authorize_across_providers() {
    let secret = HmacSha256Algorithm::generate_key().unwrap();
    for (iss_p, relay_p) in pairs() {
        let issuer = HmacSha256Algorithm::new_with_provider(secret.as_bytes(), iss_p);
        let relay = HmacSha256Algorithm::new_with_provider(secret.as_bytes(), relay_p);
        exercise(
            &format!("HMAC {} -> {}", iss_p.name(), relay_p.name()),
            &issuer,
            &relay,
        );
    }
}

#[test]
fn wrong_key_is_rejected_on_every_provider() {
    for (iss_p, relay_p) in pairs() {
        let issuer = Es256Algorithm::generate_with_provider(iss_p).unwrap();
        let other = Es256Algorithm::generate_with_provider(relay_p).unwrap();
        let wire = encode_token(&publisher_token(), &issuer).unwrap();
        let err = relay_authorize(
            &wire,
            &other,
            &request(MoqtAction::Publish, b"/football/m1"),
        )
        .unwrap_err();
        assert!(
            matches!(err, CatError::SignatureVerificationFailed),
            "{} -> {}: {err}",
            iss_p.name(),
            relay_p.name()
        );
    }
}

#[test]
fn algorithm_confusion_is_rejected() {
    // An HMAC token must not verify under an ES256 key and vice versa,
    // whichever providers sit on either side.
    for (iss_p, relay_p) in pairs() {
        let hmac = HmacSha256Algorithm::new_with_provider(&[1u8; 32], iss_p);
        let es = Es256Algorithm::generate_with_provider(relay_p).unwrap();
        let hmac_wire = encode_token(&publisher_token(), &hmac).unwrap();
        assert!(Decoder::with_algorithm(&es).decode(&hmac_wire).is_err());
        let es_wire = encode_token(&publisher_token(), &es).unwrap();
        assert!(Decoder::with_algorithm(&hmac).decode(&es_wire).is_err());
    }
}

#[test]
fn resolver_pinned_issuer_flow() {
    for (iss_p, relay_p) in pairs() {
        let issuer = Es256Algorithm::generate_with_provider(iss_p).unwrap();
        let spki = issuer.verifying_key().to_public_key_der().unwrap();
        let relay_key =
            Es256Algorithm::from_public_key_der_with_provider(spki.as_bytes(), relay_p).unwrap();
        let resolver = SingleKeyResolver::new(relay_key, ISS);

        let wire = encode_token(&publisher_token(), &issuer).unwrap();
        let validated = Decoder::with_resolver(&resolver)
            .decode(&wire)
            .unwrap()
            .validate(&token_validator())
            .unwrap();
        MoqtValidator::new()
            .authorize(&validated, &request(MoqtAction::Publish, b"/football/m2"))
            .unwrap();

        // Same key, foreign issuer: the resolver must refuse before verify.
        let foreign =
            encode_token(&publisher_token().with_issuer("https://evil"), &issuer).unwrap();
        assert!(Decoder::with_resolver(&resolver).decode(&foreign).is_err());
    }
}

#[test]
fn dpop_bound_token_end_to_end() {
    // DPoP proof verification uses the default provider (the key is
    // embedded in the proof); the CAT itself is signed per pair.
    for (iss_p, relay_p) in pairs() {
        let holder = Es256Algorithm::generate_with_provider(iss_p).unwrap();
        let jwk = Jwk::from_es256_verifying_key(holder.verifying_key()).unwrap();
        let jkt = jwk.thumbprint().unwrap();

        let issuer = Es256Algorithm::generate_with_provider(iss_p).unwrap();
        let spki = issuer.verifying_key().to_public_key_der().unwrap();
        let relay_key =
            Es256Algorithm::from_public_key_der_with_provider(spki.as_bytes(), relay_p).unwrap();

        let token = publisher_token().with_confirmation(jkt);
        let wire = encode_token(&token, &issuer).unwrap();
        let validated = Decoder::with_algorithm(&relay_key)
            .decode(&wire)
            .unwrap()
            .validate(&token_validator())
            .unwrap();

        let mut proof = DpopProof::create_for_moqt(
            MoqtAction::Publish,
            vec![NS.to_vec()],
            b"/football/m3",
            ALG_ES256,
            jwk.clone(),
        )
        .with_replay_id(generate_jti())
        .with_access_token_hash(compute_access_token_hash(validated.serialized()));
        proof.sign(&holder).unwrap();

        let settings = CatDpopSettings::new().with_window(300).unwrap();
        let validator = MoqtValidator::new().dpop_best_effort(settings.clone());
        validator
            .authorize(
                &validated,
                &request(MoqtAction::Publish, b"/football/m3").with_dpop_proof(proof),
            )
            .unwrap_or_else(|e| panic!("{} -> {}: {e}", iss_p.name(), relay_p.name()));

        // Proof signed by a key other than the one the token is bound to.
        let imposter = Es256Algorithm::generate_with_provider(relay_p).unwrap();
        let mut forged = DpopProof::create_for_moqt(
            MoqtAction::Publish,
            vec![NS.to_vec()],
            b"/football/m3",
            ALG_ES256,
            jwk,
        )
        .with_replay_id(generate_jti())
        .with_access_token_hash(compute_access_token_hash(validated.serialized()));
        forged.sign(&imposter).unwrap();
        assert!(
            MoqtValidator::new()
                .dpop_best_effort(settings)
                .authorize(
                    &validated,
                    &request(MoqtAction::Publish, b"/football/m3").with_dpop_proof(forged),
                )
                .is_err()
        );
    }
}

#[test]
fn encrypted_envelope_round_trip_on_default_provider() {
    let key = [0x42u8; 32];
    let inner = encode_token(
        &publisher_token(),
        &HmacSha256Algorithm::new(b"0123456789abcdef0123456789abcdef"),
    )
    .unwrap();
    let sealed = cose_encrypt0(&inner, &key, &EncryptionAlgorithm::A256Gcm).unwrap();
    assert_eq!(cose_decrypt0(&sealed, &key).unwrap(), inner);

    let mut tampered = sealed.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    assert!(cose_decrypt0(&tampered, &key).is_err());
    assert!(cose_decrypt0(&sealed, &[0x43u8; 32]).is_err());

    // Fresh nonce per seal.
    let again = cose_encrypt0(&inner, &key, &EncryptionAlgorithm::A256Gcm).unwrap();
    assert_ne!(sealed, again);
}
