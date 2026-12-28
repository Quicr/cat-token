// SPDX-FileCopyrightText: Copyright (c) 2022 Quicr
// SPDX-License-Identifier: BSD-2-Clause

use cat_token::*;

#[test]
fn test_valid_prefix_form_accepted() {
    let key = HmacSha256Algorithm::generate_key().unwrap();
    let alg = HmacSha256Algorithm::from_secret_key(&key);

    let token = CatToken::new().with_ip_range("192.168.0.0/16").unwrap();

    let encoded = encode_token(&token, &alg).unwrap();
    let decoded = Decoder::with_algorithm(&alg)
        .decode(&encoded)
        .unwrap()
        .into_unvalidated_token();
    assert!(decoded.cat.catnip.is_some());
}

#[test]
fn test_address_with_prefix_form_rejected() {
    let key = HmacSha256Algorithm::generate_key().unwrap();
    let alg = HmacSha256Algorithm::from_secret_key(&key);

    // Manually build a COSE_Mac0 with a catnip containing address-with-prefix form:
    // prefix length /8 but 4 bytes (full address) instead of 1 byte
    let mut claims = std::collections::BTreeMap::new();
    let nip_array = cat_token::cbor::Value::Array(vec![cat_token::cbor::Value::Tag(
        52,
        Box::new(cat_token::cbor::Value::Map(vec![(
            cat_token::cbor::Value::Integer(8.into()), // /8 prefix
            cat_token::cbor::Value::Bytes(vec![192, 168, 1, 1]), // 4 bytes = address-with-prefix form
        )])),
    )]);
    claims.insert(311i64, nip_array);

    let cbor_map: Vec<(cat_token::cbor::Value, cat_token::cbor::Value)> = claims
        .into_iter()
        .map(|(k, v)| (cat_token::cbor::Value::Integer(k.into()), v))
        .collect();
    let mut payload_buf = Vec::new();
    cat_token::cbor::to_vec_in_order(&cat_token::cbor::Value::Map(cbor_map))
        .map(|v| payload_buf.extend_from_slice(&v))
        .unwrap();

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
        crypto::create_signing_input(&header_buf, &payload_buf, ALG_HMAC256_256).unwrap();
    let signature = alg.sign(&signing_input).unwrap();

    let cose_array = cat_token::cbor::Value::Array(vec![
        cat_token::cbor::Value::Bytes(header_buf),
        cat_token::cbor::Value::Map(vec![]),
        cat_token::cbor::Value::Bytes(payload_buf),
        cat_token::cbor::Value::Bytes(signature),
    ]);
    let tagged = cat_token::cbor::Value::Tag(17, Box::new(cose_array));
    let mut cose_bytes = Vec::new();
    cat_token::cbor::to_vec_in_order(&tagged)
        .map(|v| cose_bytes.extend_from_slice(&v))
        .unwrap();

    let result = Decoder::with_algorithm(&alg).decode(&cose_bytes);
    assert!(result.is_err(), "address-with-prefix form must be rejected");
}

#[test]
fn test_ipv6_address_with_prefix_form_rejected() {
    let key = HmacSha256Algorithm::generate_key().unwrap();
    let alg = HmacSha256Algorithm::from_secret_key(&key);

    // /48 prefix with 16 bytes (full address) instead of 6 bytes
    let mut claims = std::collections::BTreeMap::new();
    let nip_array = cat_token::cbor::Value::Array(vec![cat_token::cbor::Value::Tag(
        54,
        Box::new(cat_token::cbor::Value::Map(vec![(
            cat_token::cbor::Value::Integer(48.into()),
            cat_token::cbor::Value::Bytes(vec![
                0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
            ]),
        )])),
    )]);
    claims.insert(311i64, nip_array);

    let cbor_map: Vec<(cat_token::cbor::Value, cat_token::cbor::Value)> = claims
        .into_iter()
        .map(|(k, v)| (cat_token::cbor::Value::Integer(k.into()), v))
        .collect();
    let mut payload_buf = Vec::new();
    cat_token::cbor::to_vec_in_order(&cat_token::cbor::Value::Map(cbor_map))
        .map(|v| payload_buf.extend_from_slice(&v))
        .unwrap();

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
        crypto::create_signing_input(&header_buf, &payload_buf, ALG_HMAC256_256).unwrap();
    let signature = alg.sign(&signing_input).unwrap();

    let cose_array = cat_token::cbor::Value::Array(vec![
        cat_token::cbor::Value::Bytes(header_buf),
        cat_token::cbor::Value::Map(vec![]),
        cat_token::cbor::Value::Bytes(payload_buf),
        cat_token::cbor::Value::Bytes(signature),
    ]);
    let tagged = cat_token::cbor::Value::Tag(17, Box::new(cose_array));
    let mut cose_bytes = Vec::new();
    cat_token::cbor::to_vec_in_order(&tagged)
        .map(|v| cose_bytes.extend_from_slice(&v))
        .unwrap();

    assert!(Decoder::with_algorithm(&alg).decode(&cose_bytes).is_err());
}
