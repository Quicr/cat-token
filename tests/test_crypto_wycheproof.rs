// SPDX-FileCopyrightText: Copyright (c) 2022 Quicr
// SPDX-License-Identifier: BSD-2-Clause
//
// Wycheproof ML-DSA-65 / ML-DSA-87 vectors (`pqc` feature) against every
// compiled provider, through the public `MlDsa*Algorithm` API so the
// crate's policy layer is exercised too.
//
// The vector files in `tests/test_data/wycheproof/` are verbatim copies of
// C2SP/wycheproof `testvectors_v1/` at commit
// c0cfeee0654850a5f407628a00381e6e685227cd (Apache-2.0); see the README in
// that directory for blob hashes. Applied per the upstream `doc/mldsa.md`:
//
// - `*_verify_test.json`: every vector with a message. cat-token verifies
//   with the empty context only (RFC 9964), so a vector with a non-empty
//   context must be rejected whatever its expected result.
// - `*_sign_seed_test.json`: key generation from the seed must reproduce
//   the published public key on every provider, and the seed PKCS#8 must
//   match ours byte for byte. RustCrypto signs deterministically, so it
//   must reproduce every deterministic empty-context signature exactly;
//   BoringSSL signs hedged, so its own signatures are verified instead.
//   Vectors that only exist as external-mu ("Internal") or with `rnd` are
//   out of reach of a message-level API and are counted as skipped.

#![cfg(feature = "pqc")]

use cat_token::crypto::mldsa::{MlDsaParameterSet, pkcs8, spki};
use cat_token::crypto::{CryptoProvider, MlDsa65Algorithm, MlDsa87Algorithm, RUST_CRYPTO};
use cat_token::{CatError, CryptographicAlgorithm};
use serde_json::Value;
use std::path::PathBuf;

/// Object-safe view of the two ML-DSA algorithm types.
struct Key(Box<dyn CryptographicAlgorithm>, Vec<u8>);

fn load_public(
    set: MlDsaParameterSet,
    der: &[u8],
    p: &'static dyn CryptoProvider,
) -> Result<Key, CatError> {
    Ok(match set {
        MlDsaParameterSet::MlDsa65 => {
            let k = MlDsa65Algorithm::from_public_key_der_with_provider(der, p)?;
            let raw = k.public_key_bytes().to_vec();
            Key(Box::new(k), raw)
        }
        MlDsaParameterSet::MlDsa87 => {
            let k = MlDsa87Algorithm::from_public_key_der_with_provider(der, p)?;
            let raw = k.public_key_bytes().to_vec();
            Key(Box::new(k), raw)
        }
        _ => unreachable!("parameter set not under test"),
    })
}

fn load_private(
    set: MlDsaParameterSet,
    der: &[u8],
    p: &'static dyn CryptoProvider,
) -> Result<Key, CatError> {
    Ok(match set {
        MlDsaParameterSet::MlDsa65 => {
            let k = MlDsa65Algorithm::from_private_key_der_with_provider(der, p)?;
            let raw = k.public_key_bytes().to_vec();
            Key(Box::new(k), raw)
        }
        MlDsaParameterSet::MlDsa87 => {
            let k = MlDsa87Algorithm::from_private_key_der_with_provider(der, p)?;
            let raw = k.public_key_bytes().to_vec();
            Key(Box::new(k), raw)
        }
        _ => unreachable!("parameter set not under test"),
    })
}

fn providers() -> Vec<&'static dyn CryptoProvider> {
    #[allow(unused_mut)]
    let mut v: Vec<&'static dyn CryptoProvider> = vec![&RUST_CRYPTO];
    #[cfg(feature = "boringssl")]
    v.push(&cat_token::crypto::BORINGSSL);
    // A `fips` build refuses keys bound to non-FIPS providers.
    v.retain(|p| !cat_token::crypto::FIPS_ENFORCED || p.fips_mode());
    v
}

fn load(name: &str) -> Value {
    let path: PathBuf = [
        env!("CARGO_MANIFEST_DIR"),
        "tests/test_data/wycheproof",
        name,
    ]
    .iter()
    .collect();
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    serde_json::from_str(&text).unwrap()
}

/// A hex field, or `None` when it is absent or `null`.
fn bytes(v: &Value, field: &str) -> Option<Vec<u8>> {
    let s = v.get(field)?;
    if s.is_null() {
        return None;
    }
    Some(hex::decode(s.as_str().expect("hex string")).expect("valid hex"))
}

fn tests(group: &Value) -> &Vec<Value> {
    group["tests"].as_array().unwrap()
}

fn label(set: MlDsaParameterSet, p: &dyn CryptoProvider, t: &Value) -> String {
    format!(
        "{} [{}] tcId {} ({})",
        set.name(),
        p.name(),
        t["tcId"],
        t["comment"].as_str().unwrap_or("")
    )
}

fn run_verify(set: MlDsaParameterSet, file: &str, expected_tests: usize) {
    let doc = load(file);
    assert_eq!(doc["algorithm"], set.name());
    assert_eq!(
        doc["numberOfTests"], expected_tests as u64,
        "{file} changed"
    );

    for p in providers() {
        let (mut ran, mut ctx_rejected, mut valid_seen, mut invalid_seen) = (0, 0, 0, 0);
        for group in doc["testGroups"].as_array().unwrap() {
            let raw = bytes(group, "publicKey").unwrap();
            // Our SPKI encoder must agree with Wycheproof's whenever the
            // key has the right length; otherwise the key must not load.
            let key = match spki(set, &raw) {
                Some(der) => {
                    if let Some(expected) = bytes(group, "publicKeyDer") {
                        assert_eq!(der, expected, "{}: SPKI encoding differs", set.name());
                    }
                    Some(load_public(set, &der, p).unwrap())
                }
                None => None,
            };
            for t in tests(group) {
                let Some(msg) = bytes(t, "msg") else { continue };
                let sig = bytes(t, "sig").unwrap();
                let valid = t["result"] == "valid";
                let has_ctx = bytes(t, "ctx").is_some_and(|c| !c.is_empty());
                let what = label(set, p, t);
                ran += 1;

                let Some(key) = &key else {
                    assert!(!valid, "{what}: valid vector with a malformed public key");
                    invalid_seen += 1;
                    continue;
                };
                let result = key.0.verify(&msg, &sig);
                if has_ctx {
                    // Empty-context API: a context-bound signature never verifies.
                    assert!(
                        matches!(result, Err(CatError::SignatureVerificationFailed)),
                        "{what}: context-bound signature accepted with empty context"
                    );
                    ctx_rejected += 1;
                } else if valid {
                    result.unwrap_or_else(|e| panic!("{what}: valid signature rejected: {e}"));
                    valid_seen += 1;
                } else {
                    assert!(
                        matches!(result, Err(CatError::SignatureVerificationFailed)),
                        "{what}: invalid signature accepted ({result:?})"
                    );
                    invalid_seen += 1;
                }
            }
        }
        // Guard against the filter silently skipping everything.
        assert!(
            valid_seen >= 50 && invalid_seen >= 100 && ctx_rejected >= 5,
            "{} [{}]: ran {ran}, valid {valid_seen}, invalid {invalid_seen}, ctx {ctx_rejected}",
            set.name(),
            p.name()
        );
    }
}

fn run_sign_seed(set: MlDsaParameterSet, file: &str, expected_tests: usize) {
    let doc = load(file);
    assert_eq!(doc["algorithm"], set.name());
    assert_eq!(
        doc["numberOfTests"], expected_tests as u64,
        "{file} changed"
    );

    for p in providers() {
        let deterministic = p.name() == RUST_CRYPTO.name();
        let (mut keygen, mut exact, mut hedged, mut bad_seed, mut skipped) = (0, 0, 0, 0, 0);
        for group in doc["testGroups"].as_array().unwrap() {
            let seed = bytes(group, "privateSeed").unwrap();
            let wp_pkcs8 = bytes(group, "privateKeyPkcs8");

            let Ok(seed) = <[u8; 32]>::try_from(seed.as_slice()) else {
                // Wrong-length seed: its PKCS#8 must be refused.
                let der = wp_pkcs8.expect("bad-seed group carries a PKCS#8");
                assert!(
                    load_private(set, &der, p).is_err(),
                    "{} [{}]: {}-byte seed accepted",
                    set.name(),
                    p.name(),
                    seed.len()
                );
                bad_seed += 1;
                continue;
            };
            let public = bytes(group, "publicKey").expect("valid-seed group has a public key");
            let der = pkcs8(set, &seed);
            if let Some(expected) = &wp_pkcs8 {
                assert_eq!(
                    &der[..],
                    &expected[..],
                    "{}: PKCS#8 encoding differs",
                    set.name()
                );
            }
            let key = load_private(set, &der, p).unwrap();
            assert_eq!(
                key.1,
                public,
                "{} [{}]: KeyGen from seed",
                set.name(),
                p.name()
            );
            keygen += 1;

            for t in tests(group) {
                let what = label(set, p, t);
                let has_ctx = bytes(t, "ctx").is_some_and(|c| !c.is_empty());
                let (Some(msg), false, None, "valid") = (
                    bytes(t, "msg"),
                    has_ctx,
                    t.get("rnd"),
                    t["result"].as_str().unwrap(),
                ) else {
                    skipped += 1;
                    continue;
                };
                let expected = bytes(t, "sig").unwrap();
                let sig = key.0.sign(&msg).unwrap();
                if deterministic {
                    assert_eq!(sig, expected, "{what}: deterministic signature differs");
                    exact += 1;
                } else {
                    key.0.verify(&msg, &sig).unwrap();
                    key.0
                        .verify(&msg, &expected)
                        .unwrap_or_else(|e| panic!("{what}: reference signature rejected: {e}"));
                    hedged += 1;
                }
            }
        }
        assert!(
            keygen >= 30 && bad_seed == 3 && exact + hedged >= 70,
            "{} [{}]: keygen {keygen}, exact {exact}, hedged {hedged}, bad seeds {bad_seed}, skipped {skipped}",
            set.name(),
            p.name()
        );
    }
}

#[test]
fn wycheproof_ml_dsa_65_verify() {
    run_verify(MlDsaParameterSet::MlDsa65, "mldsa_65_verify_test.json", 210);
}

#[test]
fn wycheproof_ml_dsa_87_verify() {
    run_verify(MlDsaParameterSet::MlDsa87, "mldsa_87_verify_test.json", 241);
}

#[test]
fn wycheproof_ml_dsa_65_sign_seed() {
    run_sign_seed(
        MlDsaParameterSet::MlDsa65,
        "mldsa_65_sign_seed_test.json",
        105,
    );
}

#[test]
fn wycheproof_ml_dsa_87_sign_seed() {
    run_sign_seed(
        MlDsaParameterSet::MlDsa87,
        "mldsa_87_sign_seed_test.json",
        96,
    );
}
