// SPDX-FileCopyrightText: Copyright (c) 2022 Quicr
// SPDX-License-Identifier: BSD-2-Clause
//
// ML-DSA-65 and ML-DSA-87 (`pqc` feature): key handling, policy, and
// issuer -> relay flows across every (issuer provider, relay provider)
// pair in this build. Every test runs for both parameter sets.

#![cfg(all(feature = "pqc", feature = "moqt"))]
// The RustCrypto-pinned signature test is compiled out under `fips`.
#![cfg_attr(feature = "fips", allow(dead_code))]

use cat_token::crypto::mldsa::{MlDsaParameterSet, pkcs8};
use cat_token::crypto::{
    ALG_ML_DSA_65, ALG_ML_DSA_87, CryptoProvider, MlDsa65Algorithm, MlDsa87Algorithm, RUST_CRYPTO,
};
use cat_token::dpop::generate_jti;
use cat_token::moqt::{MoqtScopeBuilder, MoqtValidator, RelayRequestContext};
use cat_token::pipeline::AdmissionPolicy;
use cat_token::*;
use chrono::{Duration, Utc};
use sha2::{Digest, Sha256};

const ISS: &str = "https://auth.example.com";
const AUD: &str = "moqt-relay.example.com";
const NS: &[u8] = b"live.sports.example.com";

/// The two algorithm types behind one interface, so each test covers both.
trait PqKey: CryptographicAlgorithm + Sized + 'static {
    const SET: MlDsaParameterSet;
    const ALG: i64;
    /// RFC 9881 / LAMPS `ML-DSA-*-seed.priv` (seed 00 01 .. 1f).
    const LAMPS_SEED_PEM: &'static str;
    /// SHA-256 of the matching LAMPS `ML-DSA-*.pub` SPKI.
    const LAMPS_SPKI_SHA256: &'static str;
    /// SHA-256 of the RustCrypto deterministic signature over
    /// `DETERMINISTIC_MSG` with the LAMPS key.
    const PINNED_SIG_SHA256: &'static str;

    fn new_with_key_pair() -> Result<Self, CatError>;
    fn generate_with_provider(p: &'static dyn CryptoProvider) -> Result<Self, CatError>;
    fn from_public_key_bytes(raw: &[u8]) -> Result<Self, CatError>;
    fn from_public_key_der(der: &[u8]) -> Result<Self, CatError>;
    fn from_public_key_der_with_provider(
        der: &[u8],
        p: &'static dyn CryptoProvider,
    ) -> Result<Self, CatError>;
    fn from_private_key_pem(pem: &str) -> Result<Self, CatError>;
    fn from_private_key_der_with_provider(
        der: &[u8],
        p: &'static dyn CryptoProvider,
    ) -> Result<Self, CatError>;
    fn public_key_bytes(&self) -> &[u8];
    fn public_key_der(&self) -> Vec<u8>;
    fn provider_name(&self) -> &'static str;
}

macro_rules! pq_key {
    ($ty:ty, $alg:expr, $pem:expr, $spki:expr, $sig:expr) => {
        impl PqKey for $ty {
            const SET: MlDsaParameterSet = <$ty>::PARAMETER_SET;
            const ALG: i64 = $alg;
            const LAMPS_SEED_PEM: &'static str = $pem;
            const LAMPS_SPKI_SHA256: &'static str = $spki;
            const PINNED_SIG_SHA256: &'static str = $sig;
            fn new_with_key_pair() -> Result<Self, CatError> {
                <$ty>::new_with_key_pair()
            }
            fn generate_with_provider(p: &'static dyn CryptoProvider) -> Result<Self, CatError> {
                <$ty>::generate_with_provider(p)
            }
            fn from_public_key_bytes(raw: &[u8]) -> Result<Self, CatError> {
                <$ty>::from_public_key_bytes(raw)
            }
            fn from_public_key_der(der: &[u8]) -> Result<Self, CatError> {
                <$ty>::from_public_key_der(der)
            }
            fn from_public_key_der_with_provider(
                der: &[u8],
                p: &'static dyn CryptoProvider,
            ) -> Result<Self, CatError> {
                <$ty>::from_public_key_der_with_provider(der, p)
            }
            fn from_private_key_pem(pem: &str) -> Result<Self, CatError> {
                <$ty>::from_private_key_pem(pem)
            }
            fn from_private_key_der_with_provider(
                der: &[u8],
                p: &'static dyn CryptoProvider,
            ) -> Result<Self, CatError> {
                <$ty>::from_private_key_der_with_provider(der, p)
            }
            fn public_key_bytes(&self) -> &[u8] {
                <$ty>::public_key_bytes(self)
            }
            fn public_key_der(&self) -> Vec<u8> {
                <$ty>::public_key_der(self)
            }
            fn provider_name(&self) -> &'static str {
                <$ty>::provider_name(self)
            }
        }
    };
}

pq_key!(
    MlDsa65Algorithm,
    ALG_ML_DSA_65,
    "-----BEGIN PRIVATE KEY-----
MDQCAQAwCwYJYIZIAWUDBAMSBCKAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZ
GhscHR4f
-----END PRIVATE KEY-----
",
    "b8b62131bfbe84433efb2273d7f5b87f7a22854a2cfd366fc2aead86d837c52d",
    "ab35dc8712a5b005d548ae06f96cad4e6c580b5ed39e6cffddc21b867326e4e2"
);
pq_key!(
    MlDsa87Algorithm,
    ALG_ML_DSA_87,
    "-----BEGIN PRIVATE KEY-----
MDQCAQAwCwYJYIZIAWUDBAMTBCKAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZ
GhscHR4f
-----END PRIVATE KEY-----
",
    "07e57c4f14dbad1267f621ec3777b4e2e6c4fbc4c22fbb87510ff8e0b3c6a642",
    "6d386a933d77a84698be36446fdfbcd1a56d2564fa1b1168e02002999d85399f"
);

/// Run `f` for both parameter sets.
macro_rules! for_each_set {
    ($f:ident) => {
        $f::<MlDsa65Algorithm>();
        $f::<MlDsa87Algorithm>();
    };
}

const DETERMINISTIC_MSG: &[u8] = b"cat-token ML-DSA";

fn providers() -> Vec<&'static dyn CryptoProvider> {
    #[allow(unused_mut)]
    let mut v: Vec<&'static dyn CryptoProvider> = vec![&RUST_CRYPTO];
    #[cfg(feature = "boringssl")]
    v.push(&cat_token::crypto::BORINGSSL);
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

fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

fn lamps_pkcs8(set: MlDsaParameterSet) -> Vec<u8> {
    pkcs8(set, &std::array::from_fn(|i| i as u8)).to_vec()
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

fn lamps_example_key_loads<K: PqKey>() {
    for p in providers() {
        let from_pem = K::from_private_key_pem(K::LAMPS_SEED_PEM).unwrap();
        let from_der = K::from_private_key_der_with_provider(&lamps_pkcs8(K::SET), p).unwrap();
        assert_eq!(sha256_hex(&from_der.public_key_der()), K::LAMPS_SPKI_SHA256);
        assert_eq!(from_pem.public_key_bytes(), from_der.public_key_bytes());
        assert_eq!(from_der.provider_name(), p.name());
        assert_eq!(from_der.algorithm_id(), K::ALG);
    }
}

#[test]
fn lamps_example_keys_load_on_every_provider() {
    for_each_set!(lamps_example_key_loads);
}

fn deterministic_and_pinned<K: PqKey>() {
    // FIPS 204 deterministic variant: fixed key + message => fixed bytes.
    // Pins the RustCrypto output so a backend or dependency change that
    // alters signatures is caught; BoringSSL signs hedged and is checked
    // for verification only.
    let key = K::from_private_key_der_with_provider(&lamps_pkcs8(K::SET), &RUST_CRYPTO).unwrap();
    let sig = key.sign(DETERMINISTIC_MSG).unwrap();
    assert_eq!(sig, key.sign(DETERMINISTIC_MSG).unwrap());
    assert_eq!(
        sha256_hex(&sig),
        K::PINNED_SIG_SHA256,
        "{} RustCrypto deterministic signature changed",
        K::SET.name()
    );
    for p in providers() {
        let v = K::from_public_key_der_with_provider(&key.public_key_der(), p).unwrap();
        v.verify(DETERMINISTIC_MSG, &sig).unwrap();
    }
}

// Pins RustCrypto output, which a `fips` build refuses to run.
#[cfg(not(feature = "fips"))]
#[test]
fn rustcrypto_signatures_are_deterministic_and_pinned() {
    for_each_set!(deterministic_and_pinned);
}

fn issue_and_authorize<K: PqKey>() {
    for (iss_p, relay_p) in pairs() {
        let label = format!("{} {} -> {}", K::SET.name(), iss_p.name(), relay_p.name());
        let issuer = K::generate_with_provider(iss_p).unwrap();
        let relay =
            K::from_public_key_der_with_provider(&issuer.public_key_der(), relay_p).unwrap();
        assert_eq!(relay.algorithm_id(), K::ALG);

        let wire = encode_token(&publisher_token(), &issuer).unwrap();
        // Signature dominates the size; still far under the 16 KiB cap.
        let sig_len = K::SET.signature_len();
        assert!(
            wire.len() > sig_len && wire.len() < sig_len + 1024,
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
fn issue_and_authorize_across_providers() {
    for_each_set!(issue_and_authorize);
}

fn wrong_key<K: PqKey>() {
    for (iss_p, relay_p) in pairs() {
        let issuer = K::generate_with_provider(iss_p).unwrap();
        let other = K::generate_with_provider(relay_p).unwrap();
        let wire = encode_token(&publisher_token(), &issuer).unwrap();
        let err = relay_authorize(&wire, &other).unwrap_err();
        assert!(
            matches!(err, CatError::SignatureVerificationFailed),
            "{err}"
        );
    }
}

#[test]
fn wrong_key_is_rejected() {
    for_each_set!(wrong_key);
}

fn algorithm_confusion<K: PqKey>() {
    for (iss_p, relay_p) in pairs() {
        let ml = K::generate_with_provider(iss_p).unwrap();
        let es = Es256Algorithm::generate_with_provider(relay_p).unwrap();
        let ml_wire = encode_token(&publisher_token(), &ml).unwrap();
        let es_wire = encode_token(&publisher_token(), &es).unwrap();
        assert!(Decoder::with_algorithm(&es).decode(&ml_wire).is_err());
        assert!(Decoder::with_algorithm(&ml).decode(&es_wire).is_err());
    }
}

#[test]
fn algorithm_confusion_is_rejected() {
    for_each_set!(algorithm_confusion);
}

#[test]
fn parameter_sets_do_not_cross_verify() {
    // A token signed at one level must not verify under a key of the
    // other, and keys of one level never load as the other.
    let k65 = MlDsa65Algorithm::new_with_key_pair().unwrap();
    let k87 = MlDsa87Algorithm::new_with_key_pair().unwrap();
    let w65 = encode_token(&publisher_token(), &k65).unwrap();
    let w87 = encode_token(&publisher_token(), &k87).unwrap();
    assert!(Decoder::with_algorithm(&k87).decode(&w65).is_err());
    assert!(Decoder::with_algorithm(&k65).decode(&w87).is_err());
    assert!(MlDsa87Algorithm::from_public_key_der(&k65.public_key_der()).is_err());
    assert!(MlDsa65Algorithm::from_public_key_der(&k87.public_key_der()).is_err());
    assert!(
        MlDsa87Algorithm::from_private_key_pem(<MlDsa65Algorithm as PqKey>::LAMPS_SEED_PEM)
            .is_err()
    );
    assert!(
        MlDsa65Algorithm::from_private_key_pem(<MlDsa87Algorithm as PqKey>::LAMPS_SEED_PEM)
            .is_err()
    );
}

fn admission_policy<K: PqKey>() {
    let key = K::new_with_key_pair().unwrap();
    let wire = encode_token(&publisher_token(), &key).unwrap();

    let classical_only = AdmissionPolicy::new().with_allowed_algorithms(vec![ALG_ES256]);
    let err = Decoder::with_algorithm(&key)
        .admission(&classical_only)
        .decode(&wire)
        .unwrap_err();
    assert!(matches!(err, CatError::AlgorithmNotAllowed { found, .. } if found == K::ALG));

    let pq = AdmissionPolicy::new().with_allowed_algorithms(vec![K::ALG]);
    Decoder::with_algorithm(&key)
        .admission(&pq)
        .decode(&wire)
        .unwrap();
}

#[test]
fn admission_policy_can_exclude_ml_dsa() {
    for_each_set!(admission_policy);
}

fn resolver_flow<K: PqKey>() {
    let issuer = K::new_with_key_pair().unwrap();
    let relay = K::from_public_key_bytes(issuer.public_key_bytes()).unwrap();
    let resolver = SingleKeyResolver::new(relay, ISS);
    let wire = encode_token(&publisher_token(), &issuer).unwrap();
    Decoder::with_resolver(&resolver)
        .decode(&wire)
        .unwrap()
        .validate(&token_validator())
        .unwrap();
}

#[test]
fn resolver_pinned_issuer_flow() {
    for_each_set!(resolver_flow);
}

fn policy<K: PqKey>() {
    let key = K::new_with_key_pair().unwrap();
    let sig = key.sign(b"m").unwrap();
    assert_eq!(sig.len(), K::SET.signature_len());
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
    assert_eq!(raw.len(), K::SET.public_key_len());
    assert!(K::from_public_key_bytes(&raw[1..]).is_err());
    assert!(K::from_public_key_bytes(&[raw, &[0]].concat()).is_err());

    let mut spki = key.public_key_der();
    spki.push(0);
    assert!(K::from_public_key_der(&spki).is_err());

    // Classical keys are not ML-DSA keys, and vice versa.
    let es = Es256Algorithm::new_with_key_pair().unwrap();
    let es_spki = p256::pkcs8::EncodePublicKey::to_public_key_der(es.verifying_key()).unwrap();
    assert!(K::from_public_key_der(es_spki.as_bytes()).is_err());
    assert!(Es256Algorithm::from_public_key_der(&key.public_key_der()).is_err());
    assert!(Ps256Algorithm::from_public_key_der(&key.public_key_der()).is_err());

    // PEM label is enforced.
    let wrong_label = K::LAMPS_SEED_PEM.replace("PRIVATE KEY", "EC PRIVATE KEY");
    assert!(K::from_private_key_pem(&wrong_label).is_err());

    // Verify-only keys cannot sign.
    let verifier = K::from_public_key_bytes(raw).unwrap();
    assert!(verifier.sign(b"m").is_err());
}

#[test]
fn policy_rejects_bad_lengths_and_encodings() {
    for_each_set!(policy);
}
