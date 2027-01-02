// SPDX-FileCopyrightText: Copyright (c) 2022 Quicr
// SPDX-License-Identifier: BSD-2-Clause
//
// Installs a counting wrapper as the process-wide provider and drives the
// public API end to end, proving that every primitive the crate uses is
// routed through the installed provider and none bypasses it.
//
// This file must stay a single #[test]: `install_default` only succeeds
// before the first cryptographic operation in the process.

#![cfg(feature = "moqt")]

use cat_token::crypto::{
    self, AeadAlgorithm, CryptoProvider, SignatureAlgorithm, SigningKeyHandle, VerifyingKeyHandle,
};
use cat_token::dpop::generate_jti;
use cat_token::jwk::Jwk;
use cat_token::moqt::{MoqtScopeBuilder, MoqtValidator, RelayRequestContext};
use cat_token::*;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

#[derive(Default)]
struct Counters {
    sha256: AtomicUsize,
    sha512_256: AtomicUsize,
    hmac: AtomicUsize,
    random: AtomicUsize,
    generate: AtomicUsize,
    import_private: AtomicUsize,
    import_public: AtomicUsize,
    sign: AtomicUsize,
    verify: AtomicUsize,
    seal: AtomicUsize,
    open: AtomicUsize,
}

static COUNTS: Counters = Counters {
    sha256: AtomicUsize::new(0),
    sha512_256: AtomicUsize::new(0),
    hmac: AtomicUsize::new(0),
    random: AtomicUsize::new(0),
    generate: AtomicUsize::new(0),
    import_private: AtomicUsize::new(0),
    import_public: AtomicUsize::new(0),
    sign: AtomicUsize::new(0),
    verify: AtomicUsize::new(0),
    seal: AtomicUsize::new(0),
    open: AtomicUsize::new(0),
};

/// Delegates to the built-in provider, counting every call.
struct Counting;

static COUNTING: Counting = Counting;

struct CountingSigner(Box<dyn SigningKeyHandle>);
struct CountingVerifier(Box<dyn VerifyingKeyHandle>);

impl SigningKeyHandle for CountingSigner {
    fn algorithm(&self) -> SignatureAlgorithm {
        self.0.algorithm()
    }
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, CatError> {
        COUNTS.sign.fetch_add(1, Relaxed);
        self.0.sign(msg)
    }
    fn public_key_spki_der(&self) -> Result<Vec<u8>, CatError> {
        self.0.public_key_spki_der()
    }
}

impl VerifyingKeyHandle for CountingVerifier {
    fn algorithm(&self) -> SignatureAlgorithm {
        self.0.algorithm()
    }
    fn verify(&self, msg: &[u8], sig: &[u8]) -> Result<(), CatError> {
        COUNTS.verify.fetch_add(1, Relaxed);
        self.0.verify(msg, sig)
    }
    fn spki_der(&self) -> Result<Vec<u8>, CatError> {
        self.0.spki_der()
    }
}

fn inner() -> &'static dyn CryptoProvider {
    crypto::builtin_provider()
}

impl CryptoProvider for Counting {
    fn name(&self) -> &'static str {
        "counting"
    }
    // A wrapper inherits the FIPS status of what it wraps, so this test
    // also runs under `--features fips`.
    fn fips_mode(&self) -> bool {
        inner().fips_mode()
    }
    fn sha256(&self, data: &[u8]) -> [u8; 32] {
        COUNTS.sha256.fetch_add(1, Relaxed);
        inner().sha256(data)
    }
    fn sha512_256(&self, data: &[u8]) -> [u8; 32] {
        COUNTS.sha512_256.fetch_add(1, Relaxed);
        inner().sha512_256(data)
    }
    fn hmac_sha256(&self, key: &[u8], data: &[u8]) -> Result<[u8; 32], CatError> {
        COUNTS.hmac.fetch_add(1, Relaxed);
        inner().hmac_sha256(key, data)
    }
    fn fill_random(&self, buf: &mut [u8]) -> Result<(), CatError> {
        COUNTS.random.fetch_add(1, Relaxed);
        inner().fill_random(buf)
    }
    fn generate_signing_key(
        &self,
        alg: SignatureAlgorithm,
    ) -> Result<Box<dyn SigningKeyHandle>, CatError> {
        COUNTS.generate.fetch_add(1, Relaxed);
        Ok(Box::new(CountingSigner(inner().generate_signing_key(alg)?)))
    }
    fn signing_key_from_pkcs8_der(
        &self,
        alg: SignatureAlgorithm,
        der: &[u8],
    ) -> Result<Box<dyn SigningKeyHandle>, CatError> {
        COUNTS.import_private.fetch_add(1, Relaxed);
        Ok(Box::new(CountingSigner(
            inner().signing_key_from_pkcs8_der(alg, der)?,
        )))
    }
    fn verifying_key_from_spki_der(
        &self,
        alg: SignatureAlgorithm,
        der: &[u8],
    ) -> Result<Box<dyn VerifyingKeyHandle>, CatError> {
        COUNTS.import_public.fetch_add(1, Relaxed);
        Ok(Box::new(CountingVerifier(
            inner().verifying_key_from_spki_der(alg, der)?,
        )))
    }
    fn aead_seal(
        &self,
        alg: AeadAlgorithm,
        key: &[u8],
        nonce: &[u8],
        aad: &[u8],
        pt: &[u8],
    ) -> Result<Vec<u8>, CatError> {
        COUNTS.seal.fetch_add(1, Relaxed);
        inner().aead_seal(alg, key, nonce, aad, pt)
    }
    fn aead_open(
        &self,
        alg: AeadAlgorithm,
        key: &[u8],
        nonce: &[u8],
        aad: &[u8],
        ct: &[u8],
    ) -> Result<Vec<u8>, CatError> {
        COUNTS.open.fetch_add(1, Relaxed);
        inner().aead_open(alg, key, nonce, aad, ct)
    }
}

#[test]
fn every_primitive_routes_through_the_installed_provider() {
    crypto::install_default(&COUNTING).expect("first crypto use in this process");
    assert_eq!(crypto::default_provider().name(), "counting");
    assert!(
        crypto::install_default(&crypto::RUST_CRYPTO).is_err(),
        "provider must be frozen once installed"
    );

    let ns = b"ns".to_vec();
    let scope = MoqtScopeBuilder::new()
        .subscriber()
        .namespace_exact(&ns)
        .track_prefix(b"t")
        .build();
    // One rule per digest: matches inside a rule are a CBOR map keyed by
    // match type, so two digests in one rule would short-circuit.
    let catu = vec![
        UriMatchRule {
            component: URI_COMPONENT_PATH,
            matches: vec![MatchValue::Sha256(crypto::hash_sha256(b"/live"))],
        },
        UriMatchRule {
            component: URI_COMPONENT_HOST,
            matches: vec![MatchValue::Sha512_256(
                crypto::RUST_CRYPTO.sha512_256(b"relay.example").to_vec(),
            )],
        },
    ];
    let token = CatToken::new()
        .with_issuer("https://iss")
        .with_single_audience("relay")
        .with_cwt_id(generate_jti())
        .with_moqt_scope(scope)
        .with_uri_match_rules(catu);

    // ES256 issue -> verify.
    let es = Es256Algorithm::new_with_key_pair().unwrap();
    assert_eq!(es.provider_name(), "counting");
    let wire = encode_token(&token, &es).unwrap();
    let validated = Decoder::with_algorithm(&es)
        .decode(&wire)
        .unwrap()
        .validate(
            &CatTokenValidator::for_expected_issuers(["https://iss"])
                .with_expected_audiences(vec!["relay".to_string()])
                .dangerously_allow_unencrypted_privacy_claims(),
        )
        .unwrap();
    let ctx = RelayRequestContext::new("relay", MoqtAction::Subscribe, vec![ns], b"t1".to_vec())
        .with_request_uri("https://relay.example/live");
    MoqtValidator::new().authorize(&validated, &ctx).unwrap();

    // PEM import, PS256, HMAC, AEAD, JWK thumbprint.
    let pem = {
        use p256::pkcs8::{EncodePublicKey, LineEnding};
        es.verifying_key()
            .to_public_key_pem(LineEnding::LF)
            .unwrap()
    };
    Es256Algorithm::from_public_key_pem(&pem).unwrap();
    let sk = p256::ecdsa::SigningKey::random(&mut p256::elliptic_curve::rand_core::OsRng);
    Es256Algorithm::from_key_pair(sk.clone(), *sk.verifying_key()).unwrap();
    let ps = Ps256Algorithm::new_with_key_pair().unwrap();
    ps.verify(b"m", &ps.sign(b"m").unwrap()).unwrap();
    let hk = HmacSha256Algorithm::generate_key().unwrap();
    let h = HmacSha256Algorithm::from_secret_key(&hk);
    h.verify(b"m", &h.sign(b"m").unwrap()).unwrap();
    let sealed = cose_encrypt0(b"secret", &[1u8; 16], &EncryptionAlgorithm::A128Gcm).unwrap();
    cose_decrypt0(&sealed, &[1u8; 16]).unwrap();
    Jwk::from_es256_verifying_key(es.verifying_key())
        .unwrap()
        .thumbprint()
        .unwrap();

    for (name, counter) in [
        ("sha256", &COUNTS.sha256),
        ("sha512_256", &COUNTS.sha512_256),
        ("hmac", &COUNTS.hmac),
        ("random", &COUNTS.random),
        ("generate", &COUNTS.generate),
        ("import_private", &COUNTS.import_private),
        ("import_public", &COUNTS.import_public),
        ("sign", &COUNTS.sign),
        ("verify", &COUNTS.verify),
        ("seal", &COUNTS.seal),
        ("open", &COUNTS.open),
    ] {
        assert!(
            counter.load(Relaxed) > 0,
            "{name} never reached the installed provider"
        );
    }
}
