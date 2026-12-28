// SPDX-FileCopyrightText: Copyright (c) 2022 Quicr
// SPDX-License-Identifier: BSD-2-Clause

//! Token-level guarantees of the strict CBOR codec: a token this crate
//! accepts has exactly one byte representation, so neither the issuer nor
//! anyone relaying the token can produce a second, differently-encoded
//! token that still validates.

use cat_token::cbor::{self, Value};
use cat_token::claims::{CompositeClaim, CompositeOperator};
use cat_token::*;

fn hmac() -> HmacSha256Algorithm {
    HmacSha256Algorithm::from_secret_key(&HmacSha256Algorithm::generate_key().unwrap())
}

fn future_exp() -> u32 {
    (std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 3600) as u32
}

/// Build a correctly MACed COSE_Mac0 around arbitrary payload bytes, so the
/// only thing under test is the payload's encoding.
fn mac0_around(payload: &[u8], alg: &HmacSha256Algorithm) -> Vec<u8> {
    let protected = cbor::to_vec(&Value::Map(vec![(
        Value::Integer(1.into()),
        Value::Integer(ALG_HMAC256_256.into()),
    )]))
    .unwrap();
    let mac_structure = cbor::to_vec(&Value::Array(vec![
        Value::Text("MAC0".into()),
        Value::Bytes(protected.clone()),
        Value::Bytes(vec![]),
        Value::Bytes(payload.to_vec()),
    ]))
    .unwrap();
    let tag = alg.sign(&mac_structure).unwrap();
    cbor::to_vec(&Value::Tag(
        17,
        Box::new(Value::Array(vec![
            Value::Bytes(protected),
            Value::Map(vec![]),
            Value::Bytes(payload.to_vec()),
            Value::Bytes(tag),
        ])),
    ))
    .unwrap()
}

fn concat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

/// `{1: "a", 4: exp}` in canonical form and in five alternative encodings
/// of the same claims. Before the strict codec every one of these verified.
#[test]
fn signed_payload_must_be_deterministic() {
    let alg = hmac();
    let decoder = Decoder::with_algorithm(&alg);
    let exp = future_exp().to_be_bytes();

    let canonical = concat(&[&[0xa2, 0x01, 0x61, b'a', 0x04, 0x1a], &exp]);
    assert!(decoder.decode(&mac0_around(&canonical, &alg)).is_ok());

    let variants: &[(&str, Vec<u8>)] = &[
        (
            "non-minimal claim key",
            concat(&[&[0xa2, 0x18, 0x01, 0x61, b'a', 0x04, 0x1a], &exp]),
        ),
        (
            "non-minimal exp value",
            concat(&[&[0xa2, 0x01, 0x61, b'a', 0x04, 0x1b, 0, 0, 0, 0], &exp]),
        ),
        (
            "indefinite-length map",
            concat(&[&[0xbf, 0x01, 0x61, b'a', 0x04, 0x1a], &exp, &[0xff]]),
        ),
        (
            "indefinite-length text",
            concat(&[&[0xa2, 0x01, 0x7f, 0x61, b'a', 0xff, 0x04, 0x1a], &exp]),
        ),
        (
            "non-minimal text length",
            concat(&[&[0xa2, 0x01, 0x78, 0x01, b'a', 0x04, 0x1a], &exp]),
        ),
        (
            "unsorted claim keys",
            concat(&[&[0xa2, 0x04, 0x1a], &exp, &[0x01, 0x61, b'a']]),
        ),
    ];
    for (name, payload) in variants {
        let err = decoder.decode(&mac0_around(payload, &alg)).unwrap_err();
        assert!(
            matches!(err, CatError::InvalidCbor(_)),
            "{name}: expected InvalidCbor, got {err:?}"
        );
    }
}

/// Floats must use the shortest exact width: `catpor` 0.5 as a double is
/// the same claim as the canonical half-precision encoding.
#[test]
fn signed_float_claim_must_be_shortest() {
    let alg = hmac();
    let decoder = Decoder::with_algorithm(&alg);
    let exp = future_exp().to_be_bytes();
    // {4: exp, 316 (moqt_reval stand-in = custom claim): 0.5}
    let half = concat(&[
        &[0xa2, 0x04, 0x1a],
        &exp,
        &[0x19, 0x02, 0x00, 0xf9, 0x38, 0x00],
    ]);
    let double = concat(&[
        &[0xa2, 0x04, 0x1a],
        &exp,
        &[0x19, 0x02, 0x00, 0xfb, 0x3f, 0xe0, 0, 0, 0, 0, 0, 0],
    ]);
    assert!(decoder.decode(&mac0_around(&half, &alg)).is_ok());
    assert!(matches!(
        decoder.decode(&mac0_around(&double, &alg)),
        Err(CatError::InvalidCbor(_))
    ));
}

/// The COSE envelope around the payload is not covered by the signature.
/// Every alternative encoding of it must be refused, otherwise anyone on
/// the path could mint byte-distinct copies of a valid token.
#[test]
fn unsigned_envelope_cannot_be_re_encoded() {
    let alg = hmac();
    let decoder = Decoder::with_algorithm(&alg);
    let token = CatToken::new()
        .with_issuer("https://issuer.example")
        .with_expiration(chrono::Utc::now() + chrono::Duration::hours(1));
    let good = encode_token(&token, &alg).unwrap();
    assert!(decoder.decode(&good).is_ok());

    // Layout: d1 84 | 4n <n-byte protected> | a0 | <payload bstr> | 58 20 <32-byte tag>
    assert_eq!(&good[..2], &[0xd1, 0x84]);
    let protected_len = usize::from(good[2] - 0x40);
    assert!(protected_len < 24);
    let unprotected_at = 3 + protected_len;
    assert_eq!(good[unprotected_at], 0xa0);
    let sig_at = good.len() - 34;
    assert_eq!(&good[sig_at..sig_at + 2], &[0x58, 0x20]);

    let splice = |at: usize, remove: usize, insert: &[u8]| {
        let mut v = good.clone();
        v.splice(at..at + remove, insert.iter().copied());
        v
    };
    let mut indefinite = splice(1, 1, &[0x9f]);
    indefinite.push(0xff);
    let mut trailing = good.clone();
    trailing.push(0x00);

    let variants: Vec<(&str, Vec<u8>)> = vec![
        ("non-minimal tag", splice(0, 1, &[0xd8, 0x11])),
        ("indefinite-length array", indefinite),
        (
            "non-minimal protected length",
            splice(2, 1, &[0x58, protected_len as u8]),
        ),
        (
            "non-minimal empty unprotected map",
            splice(unprotected_at, 1, &[0xb8, 0x00]),
        ),
        (
            "indefinite unprotected map",
            splice(unprotected_at, 1, &[0xbf, 0xff]),
        ),
        (
            "unsorted unprotected header",
            splice(unprotected_at, 1, &[0xa2, 0x04, 0x40, 0x01, 0x40]),
        ),
        (
            "duplicate unprotected label",
            splice(unprotected_at, 1, &[0xa2, 0x04, 0x40, 0x04, 0x40]),
        ),
        (
            "non-minimal signature length",
            splice(sig_at, 2, &[0x59, 0x00, 0x20]),
        ),
        ("trailing byte", trailing),
    ];
    for (name, bytes) in variants {
        assert!(decoder.decode(&bytes).is_err(), "{name} must be rejected");
    }

    // A canonical, non-empty unprotected header is still a valid token.
    let with_kid = splice(unprotected_at, 1, &[0xa1, 0x04, 0x40]);
    assert!(decoder.decode(&with_kid).is_ok());
}

/// Whatever `encode_token` emits re-encodes to identical bytes, at both the
/// envelope and the payload level.
#[test]
fn encoded_tokens_are_fixed_points() {
    let alg = hmac();
    let mut composite = CompositeClaim::new(CompositeOperator::Or);
    composite.add_token(CatToken::new().with_issuer("inner"));
    let tokens = vec![
        CatToken::new(),
        CatToken::new()
            .with_issuer("https://issuer.example")
            .with_audience(vec!["a".into(), "b".into()])
            .with_expiration(chrono::Utc::now() + chrono::Duration::hours(1))
            .with_cwt_id("id-1")
            .with_geo_coordinate(37.7749, -122.4194, 500)
            .with_geo_coordinate(45.0, 90.0, 0),
        CatToken::new().with_or_composite(composite),
    ];
    for token in tokens {
        let bytes = encode_token(&token, &alg).unwrap();
        let envelope = cbor::from_slice(&bytes).unwrap();
        assert_eq!(cbor::to_vec(&envelope).unwrap(), bytes);
        let Value::Tag(17, inner) = envelope else {
            panic!("expected COSE_Mac0")
        };
        let Value::Array(parts) = *inner else {
            panic!("expected array")
        };
        let Value::Bytes(payload) = &parts[2] else {
            panic!("expected payload bstr")
        };
        assert_eq!(
            &cbor::to_vec(&cbor::from_slice(payload).unwrap()).unwrap(),
            payload
        );
        assert!(Decoder::with_algorithm(&alg).decode(&bytes).is_ok());
    }
}

/// Custom claims carry arbitrary CBOR. The encoder canonicalizes them, so
/// a caller-built map in any order round-trips (sorted).
#[test]
fn custom_claim_values_are_canonicalized() {
    let alg = hmac();
    let value = Value::Map(vec![
        (Value::Text("zeta".into()), Value::Float(0.5)),
        (Value::Integer((-3).into()), Value::Array(vec![Value::Null])),
        (
            Value::Integer(7.into()),
            Value::Tag(32, Box::new(Value::Text("u".into()))),
        ),
    ]);
    let mut token = CatToken::new().with_issuer("i");
    token.set_custom_claim(70_000, value).unwrap();
    let bytes = encode_token(&token, &alg).unwrap();
    let decoded = Decoder::with_algorithm(&alg)
        .decode(&bytes)
        .unwrap()
        .into_unvalidated_token();
    let expected = Value::Map(vec![
        (
            Value::Integer(7.into()),
            Value::Tag(32, Box::new(Value::Text("u".into()))),
        ),
        (Value::Integer((-3).into()), Value::Array(vec![Value::Null])),
        (Value::Text("zeta".into()), Value::Float(0.5)),
    ]);
    assert_eq!(decoded.custom_claim(70_000), Some(&expected));

    // Duplicate keys and NaN cannot be encoded at all.
    let mut dup = CatToken::new();
    dup.set_custom_claim(
        70_001,
        Value::Map(vec![
            (Value::Integer(1.into()), Value::Null),
            (Value::Integer(1.into()), Value::Null),
        ]),
    )
    .unwrap();
    assert!(encode_token(&dup, &alg).is_err());
    let mut nan = CatToken::new();
    nan.set_custom_claim(70_002, Value::Float(f64::NAN))
        .unwrap();
    assert!(encode_token(&nan, &alg).is_err());
}

#[test]
fn peek_issuer_is_strict() {
    use cat_token::cwt::peek_issuer;
    // {0: 0, 1: "iss"}: iss after key 0.
    assert_eq!(
        peek_issuer(&[0xa2, 0x00, 0x00, 0x01, 0x63, b'i', b's', b's']).unwrap(),
        Some("iss".to_string())
    );
    // {2: 0}: no iss.
    assert_eq!(peek_issuer(&[0xa1, 0x02, 0x00]).unwrap(), None);
    assert_eq!(peek_issuer(&[0xa0]).unwrap(), None);
    // {1: 5}: wrong type.
    assert!(matches!(
        peek_issuer(&[0xa1, 0x01, 0x05]),
        Err(CatError::MalformedClaim { .. }) | Err(CatError::InvalidClaimValue(_))
    ));
    // Not a map.
    assert!(matches!(
        peek_issuer(&[0x80]),
        Err(CatError::InvalidTokenFormat)
    ));
    // Non-canonical anywhere in the payload, even after iss.
    for bad in [
        &[0xa1, 0x18, 0x01, 0x61, b'a'][..],
        &[0xa2, 0x01, 0x61, b'a', 0x02, 0x18, 0x00],
        &[0xa2, 0x02, 0x00, 0x01, 0x61, b'a'],
        &[0xa1, 0x01, 0x61, b'a', 0x00],
        &[0xbf, 0x01, 0x61, b'a', 0xff],
    ] {
        assert!(peek_issuer(bad).is_err(), "{bad:02x?}");
    }
}
