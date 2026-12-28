// SPDX-FileCopyrightText: Copyright (c) 2022 Quicr
// SPDX-License-Identifier: BSD-2-Clause

use cat_token::*;

#[test]
fn test_cnf_jkt_label_is_323() {
    assert_eq!(CNF_JKT, 323, "CNF_JKT must be 323 per CTA-5007-B §4.8.1");
}

#[test]
fn test_cnf_jkt_legacy_label_accepted() {
    // CNF_JKT_LEGACY (3) is internal, but verified through decode_legacy_label_3 test below
    assert_eq!(cat_token::claims::CNF_JKT, 323);
}

#[test]
fn test_encoded_token_uses_label_323() {
    let key = HmacSha256Algorithm::generate_key().unwrap();
    let alg = HmacSha256Algorithm::from_secret_key(&key);

    let jkt_bytes = vec![0xAA; 32];
    let token = CatToken::new()
        .with_issuer("https://example.com")
        .with_confirmation(jkt_bytes.clone());

    let cose_bytes = encode_token(&token, &alg).unwrap();

    let value: cat_token::cbor::Value = cat_token::cbor::from_slice(cose_bytes.as_slice()).unwrap();
    let arr = match value {
        cat_token::cbor::Value::Tag(17, inner) => match *inner {
            cat_token::cbor::Value::Array(a) => a,
            _ => panic!("expected array"),
        },
        _ => panic!("expected COSE_Mac0 tag"),
    };

    let payload_cbor = match &arr[2] {
        cat_token::cbor::Value::Bytes(b) => b.clone(),
        _ => panic!("expected bytes"),
    };

    let payload: cat_token::cbor::Value =
        cat_token::cbor::from_slice(payload_cbor.as_slice()).unwrap();
    if let cat_token::cbor::Value::Map(map) = payload {
        for (k, v) in &map {
            if let cat_token::cbor::Value::Integer(ki) = k {
                let key_val: i64 = (*ki).try_into().unwrap();
                if key_val == 8 {
                    // cnf claim
                    if let cat_token::cbor::Value::Map(cnf_map) = v {
                        for (ck, _cv) in cnf_map {
                            if let cat_token::cbor::Value::Integer(cki) = ck {
                                let cnf_key: i64 = (*cki).try_into().unwrap();
                                assert_eq!(cnf_key, 323, "jkt must be encoded at label 323");
                                return;
                            }
                        }
                    }
                }
            }
        }
        panic!("cnf claim not found in payload");
    }
}

#[test]
fn test_decode_legacy_label_3() {
    let key = HmacSha256Algorithm::generate_key().unwrap();
    let alg = HmacSha256Algorithm::from_secret_key(&key);

    let jkt_bytes = vec![0xBB; 32];

    // Manually build a payload with cnf using legacy label 3
    let mut claims_map = std::collections::BTreeMap::new();
    claims_map.insert(
        1i64,
        cat_token::cbor::Value::Text("https://example.com".to_string()),
    );
    let cnf_map = vec![(
        cat_token::cbor::Value::Integer(3.into()), // legacy label
        cat_token::cbor::Value::Bytes(jkt_bytes.clone()),
    )];
    claims_map.insert(8i64, cat_token::cbor::Value::Map(cnf_map));

    let cbor_map: Vec<(cat_token::cbor::Value, cat_token::cbor::Value)> = claims_map
        .into_iter()
        .map(|(k, v)| (cat_token::cbor::Value::Integer(k.into()), v))
        .collect();

    let mut payload_buf = Vec::new();
    cat_token::cbor::to_vec_in_order(&cat_token::cbor::Value::Map(cbor_map))
        .map(|v| payload_buf.extend_from_slice(&v))
        .unwrap();

    // Build a proper COSE_Mac0 around it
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
        cat_token::crypto::create_signing_input(&header_buf, &payload_buf, ALG_HMAC256_256)
            .unwrap();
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

    let decoded = Decoder::with_algorithm(&alg)
        .decode(&cose_bytes)
        .unwrap()
        .into_unvalidated_token();
    assert!(decoded.dpop.cnf.is_some());
    assert_eq!(decoded.dpop.cnf.unwrap().jkt, jkt_bytes);
}

#[test]
fn test_roundtrip_with_label_323() {
    let key = HmacSha256Algorithm::generate_key().unwrap();
    let alg = HmacSha256Algorithm::from_secret_key(&key);

    let jkt_bytes = vec![0xCC; 32];
    let token = CatToken::new()
        .with_issuer("https://example.com")
        .with_confirmation(jkt_bytes.clone());

    let encoded = encode_token(&token, &alg).unwrap();
    let decoded = Decoder::with_algorithm(&alg)
        .decode(&encoded)
        .unwrap()
        .into_unvalidated_token();
    assert_eq!(decoded.dpop.cnf.unwrap().jkt, jkt_bytes);
}
