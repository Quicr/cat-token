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
fn test_tagged_iss_rejected() {
    let key = HmacSha256Algorithm::generate_key().unwrap();
    let alg = HmacSha256Algorithm::from_secret_key(&key);

    let mut claims = std::collections::BTreeMap::new();
    // Wrap iss value in a CBOR tag
    claims.insert(
        1i64,
        cat_token::cbor::Value::Tag(
            99,
            Box::new(cat_token::cbor::Value::Text(
                "https://example.com".to_string(),
            )),
        ),
    );

    let cbor_map: Vec<(cat_token::cbor::Value, cat_token::cbor::Value)> = claims
        .into_iter()
        .map(|(k, v)| (cat_token::cbor::Value::Integer(k.into()), v))
        .collect();
    let mut payload_buf = Vec::new();
    cat_token::cbor::to_vec_in_order(&cat_token::cbor::Value::Map(cbor_map))
        .map(|v| payload_buf.extend_from_slice(&v))
        .unwrap();

    let cose_bytes = build_cose_mac0_with_payload(&payload_buf, &alg);
    let result = Decoder::with_algorithm(&alg).decode(&cose_bytes);
    assert!(result.is_err());
}

#[test]
fn test_tagged_exp_rejected() {
    let key = HmacSha256Algorithm::generate_key().unwrap();
    let alg = HmacSha256Algorithm::from_secret_key(&key);

    let mut claims = std::collections::BTreeMap::new();
    claims.insert(
        4i64,
        cat_token::cbor::Value::Tag(
            99,
            Box::new(cat_token::cbor::Value::Integer(1700000000.into())),
        ),
    );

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
fn test_catnip_with_proper_tags_still_works() {
    let key = HmacSha256Algorithm::generate_key().unwrap();
    let alg = HmacSha256Algorithm::from_secret_key(&key);

    let token = CatToken::new().with_ip_address("192.168.1.1").unwrap();

    let encoded = encode_token(&token, &alg).unwrap();
    let decoded = Decoder::with_algorithm(&alg)
        .decode(&encoded)
        .unwrap()
        .into_unvalidated_token();
    assert!(decoded.cat.catnip.is_some());
}

#[test]
fn test_catgeocoord_with_crs_wrapper_still_works() {
    let key = HmacSha256Algorithm::generate_key().unwrap();
    let alg = HmacSha256Algorithm::from_secret_key(&key);

    let token = CatToken::new().with_geo_coordinate(45.5, -90.5, 1000);

    let encoded = encode_token(&token, &alg).unwrap();
    let decoded = Decoder::with_algorithm(&alg)
        .decode(&encoded)
        .unwrap()
        .into_unvalidated_token();
    assert!(decoded.cat.catgeocoord.is_some());
}
