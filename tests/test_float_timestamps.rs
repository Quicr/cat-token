// SPDX-FileCopyrightText: Copyright (c) 2022 Quicr
// SPDX-License-Identifier: BSD-2-Clause

use cat_token::*;

fn build_cose_mac0_with_payload(payload_cbor: &[u8], alg: &HmacSha256Algorithm) -> Vec<u8> {
    let mut header_map = std::collections::BTreeMap::new();
    header_map.insert(1i64, cat_token::cbor::Value::Integer(5.into()));
    let header_cbor_map: Vec<(cat_token::cbor::Value, cat_token::cbor::Value)> = header_map
        .into_iter()
        .map(|(k, v)| (cat_token::cbor::Value::Integer(k.into()), v))
        .collect();
    let mut header_buf = Vec::new();
    cat_token::cbor::to_vec_in_order(&cat_token::cbor::Value::Map(header_cbor_map))
        .map(|v| header_buf.extend_from_slice(&v))
        .unwrap();

    let signing_input =
        crypto::create_signing_input(&header_buf, payload_cbor, ALG_HMAC256_256).unwrap();
    let signature = alg.sign(&signing_input).unwrap();

    let cose_array = cat_token::cbor::Value::Array(vec![
        cat_token::cbor::Value::Bytes(header_buf),
        cat_token::cbor::Value::Map(vec![]),
        cat_token::cbor::Value::Bytes(payload_cbor.to_vec()),
        cat_token::cbor::Value::Bytes(signature),
    ]);
    let tagged = cat_token::cbor::Value::Tag(17, Box::new(cose_array));
    let mut buf = Vec::new();
    cat_token::cbor::to_vec_in_order(&tagged)
        .map(|v| buf.extend_from_slice(&v))
        .unwrap();
    buf
}

#[test]
fn test_fractional_exp_rejected() {
    // Strict numeric profile: fractional numeric dates must not silently
    // truncate — they change the authorization semantics.
    let key = HmacSha256Algorithm::generate_key().unwrap();
    let alg = HmacSha256Algorithm::from_secret_key(&key);

    let ts = 1700000000.75_f64;
    let mut claims = std::collections::BTreeMap::new();
    claims.insert(1i64, cat_token::cbor::Value::Text("iss".to_string()));
    claims.insert(4i64, cat_token::cbor::Value::Float(ts));

    let cbor_map: Vec<(cat_token::cbor::Value, cat_token::cbor::Value)> = claims
        .into_iter()
        .map(|(k, v)| (cat_token::cbor::Value::Integer(k.into()), v))
        .collect();
    let mut payload_buf = Vec::new();
    cat_token::cbor::to_vec_in_order(&cat_token::cbor::Value::Map(cbor_map))
        .map(|v| payload_buf.extend_from_slice(&v))
        .unwrap();

    let cose_bytes = build_cose_mac0_with_payload(&payload_buf, &alg);
    assert!(matches!(
        Decoder::with_algorithm(&alg).decode(&cose_bytes),
        Err(CatError::InvalidClaimValue(_))
    ));
}

#[test]
fn test_fractional_nbf_rejected() {
    let key = HmacSha256Algorithm::generate_key().unwrap();
    let alg = HmacSha256Algorithm::from_secret_key(&key);

    let mut claims = std::collections::BTreeMap::new();
    claims.insert(1i64, cat_token::cbor::Value::Text("iss".to_string()));
    claims.insert(5i64, cat_token::cbor::Value::Float(1700000000.5));

    let cbor_map: Vec<(cat_token::cbor::Value, cat_token::cbor::Value)> = claims
        .into_iter()
        .map(|(k, v)| (cat_token::cbor::Value::Integer(k.into()), v))
        .collect();
    let mut payload_buf = Vec::new();
    cat_token::cbor::to_vec_in_order(&cat_token::cbor::Value::Map(cbor_map))
        .map(|v| payload_buf.extend_from_slice(&v))
        .unwrap();

    let cose_bytes = build_cose_mac0_with_payload(&payload_buf, &alg);
    assert!(matches!(
        Decoder::with_algorithm(&alg).decode(&cose_bytes),
        Err(CatError::InvalidClaimValue(_))
    ));
}

#[test]
fn test_fractional_iat_rejected() {
    let key = HmacSha256Algorithm::generate_key().unwrap();
    let alg = HmacSha256Algorithm::from_secret_key(&key);

    let mut claims = std::collections::BTreeMap::new();
    claims.insert(1i64, cat_token::cbor::Value::Text("iss".to_string()));
    claims.insert(6i64, cat_token::cbor::Value::Float(1700000000.9));

    let cbor_map: Vec<(cat_token::cbor::Value, cat_token::cbor::Value)> = claims
        .into_iter()
        .map(|(k, v)| (cat_token::cbor::Value::Integer(k.into()), v))
        .collect();
    let mut payload_buf = Vec::new();
    cat_token::cbor::to_vec_in_order(&cat_token::cbor::Value::Map(cbor_map))
        .map(|v| payload_buf.extend_from_slice(&v))
        .unwrap();

    let cose_bytes = build_cose_mac0_with_payload(&payload_buf, &alg);
    assert!(matches!(
        Decoder::with_algorithm(&alg).decode(&cose_bytes),
        Err(CatError::InvalidClaimValue(_))
    ));
}

#[test]
fn test_integer_valued_float_exp_accepted() {
    // A float that is exactly integer-valued is still accepted, since CBOR
    // may encode integer timestamps as floats and there is no truncation.
    let key = HmacSha256Algorithm::generate_key().unwrap();
    let alg = HmacSha256Algorithm::from_secret_key(&key);

    let mut claims = std::collections::BTreeMap::new();
    claims.insert(1i64, cat_token::cbor::Value::Text("iss".to_string()));
    claims.insert(4i64, cat_token::cbor::Value::Float(1700000000.0));

    let cbor_map: Vec<(cat_token::cbor::Value, cat_token::cbor::Value)> = claims
        .into_iter()
        .map(|(k, v)| (cat_token::cbor::Value::Integer(k.into()), v))
        .collect();
    let mut payload_buf = Vec::new();
    cat_token::cbor::to_vec_in_order(&cat_token::cbor::Value::Map(cbor_map))
        .map(|v| payload_buf.extend_from_slice(&v))
        .unwrap();

    let cose_bytes = build_cose_mac0_with_payload(&payload_buf, &alg);
    let decoded = Decoder::with_algorithm(&alg)
        .decode(&cose_bytes)
        .unwrap()
        .into_unvalidated_token();
    assert_eq!(decoded.core.exp, Some(1700000000));
}

#[test]
fn test_nan_timestamp_rejected() {
    let key = HmacSha256Algorithm::generate_key().unwrap();
    let alg = HmacSha256Algorithm::from_secret_key(&key);

    let mut claims = std::collections::BTreeMap::new();
    claims.insert(1i64, cat_token::cbor::Value::Text("iss".to_string()));
    claims.insert(4i64, cat_token::cbor::Value::Float(f64::NAN));

    let cbor_map: Vec<(cat_token::cbor::Value, cat_token::cbor::Value)> = claims
        .into_iter()
        .map(|(k, v)| (cat_token::cbor::Value::Integer(k.into()), v))
        .collect();
    let mut payload_buf = Vec::new();
    cat_token::cbor::to_vec_in_order(&cat_token::cbor::Value::Map(cbor_map))
        .map(|v| payload_buf.extend_from_slice(&v))
        .unwrap();

    let cose_bytes = build_cose_mac0_with_payload(&payload_buf, &alg);
    assert!(Decoder::with_algorithm(&alg).decode(&cose_bytes).is_err());
}

#[test]
fn test_negative_zero_timestamp_rejected() {
    let key = HmacSha256Algorithm::generate_key().unwrap();
    let alg = HmacSha256Algorithm::from_secret_key(&key);

    let mut claims = std::collections::BTreeMap::new();
    claims.insert(1i64, cat_token::cbor::Value::Text("iss".to_string()));
    claims.insert(5i64, cat_token::cbor::Value::Float(-0.0));

    let cbor_map: Vec<(cat_token::cbor::Value, cat_token::cbor::Value)> = claims
        .into_iter()
        .map(|(k, v)| (cat_token::cbor::Value::Integer(k.into()), v))
        .collect();
    let mut payload_buf = Vec::new();
    cat_token::cbor::to_vec_in_order(&cat_token::cbor::Value::Map(cbor_map))
        .map(|v| payload_buf.extend_from_slice(&v))
        .unwrap();

    let cose_bytes = build_cose_mac0_with_payload(&payload_buf, &alg);
    assert!(Decoder::with_algorithm(&alg).decode(&cose_bytes).is_err());
}
