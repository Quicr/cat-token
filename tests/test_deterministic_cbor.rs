// Tests for RFC 8949 §4.2.1 deterministic CBOR map key ordering.

use cat_token::*;

fn build_cbor_map(pairs: &[(i64, &str)]) -> Vec<u8> {
    let mut buf = Vec::new();
    cat_token::cbor::to_vec_in_order(&cat_token::cbor::Value::Map(
        pairs
            .iter()
            .map(|(k, v)| {
                (
                    cat_token::cbor::Value::Integer((*k).into()),
                    cat_token::cbor::Value::Text(v.to_string()),
                )
            })
            .collect(),
    ))
    .map(|v| buf.extend_from_slice(&v))
    .unwrap();
    buf
}

#[test]
fn test_sorted_keys_accepted() {
    // Keys 1 (iss), 2 (sub) in ascending order — valid
    let cbor = build_cbor_map(&[(1, "https://issuer.example.com"), (2, "subject")]);
    let result = Cwt::decode_payload(&cbor);
    assert!(result.is_ok(), "Sorted keys should be accepted");
    let token = result.unwrap();
    assert_eq!(
        token.core.iss,
        Some("https://issuer.example.com".to_string())
    );
}

#[test]
fn test_duplicate_keys_rejected() {
    // Adjacent duplicate key 1 — both in sorted position
    let map = cat_token::cbor::Value::Map(vec![
        (
            cat_token::cbor::Value::Integer(1.into()),
            cat_token::cbor::Value::Text("issuer1".to_string()),
        ),
        (
            cat_token::cbor::Value::Integer(1.into()),
            cat_token::cbor::Value::Text("issuer2".to_string()),
        ),
        (
            cat_token::cbor::Value::Integer(3.into()),
            cat_token::cbor::Value::Text("audience".to_string()),
        ),
    ]);
    let mut cbor = Vec::new();
    cat_token::cbor::to_vec_in_order(&map)
        .map(|v| cbor.extend_from_slice(&v))
        .unwrap();

    let result = Cwt::decode_payload(&cbor);
    assert!(result.is_err());
    match result {
        Err(CatError::InvalidCbor(msg)) => {
            assert!(msg.contains("Duplicate map key"), "Error: {msg}");
        }
        other => panic!("Expected InvalidCbor with duplicate key message, got: {other:?}"),
    }
}

#[test]
fn test_unsorted_keys_rejected() {
    // Keys in descending order: 3, 1 — violates RFC 8949 §4.2.1
    let map = cat_token::cbor::Value::Map(vec![
        (
            cat_token::cbor::Value::Integer(3.into()),
            cat_token::cbor::Value::Text("audience".to_string()),
        ),
        (
            cat_token::cbor::Value::Integer(1.into()),
            cat_token::cbor::Value::Text("https://issuer.example.com".to_string()),
        ),
    ]);
    let mut cbor = Vec::new();
    cat_token::cbor::to_vec_in_order(&map)
        .map(|v| cbor.extend_from_slice(&v))
        .unwrap();

    let result = Cwt::decode_payload(&cbor);
    assert!(result.is_err());
    match result {
        Err(CatError::InvalidCbor(msg)) => {
            assert!(msg.contains("deterministic order"), "Error: {msg}");
        }
        other => panic!("Expected InvalidCbor with ordering message, got: {other:?}"),
    }
}

#[test]
fn test_single_key_accepted() {
    let cbor = build_cbor_map(&[(1, "https://issuer.example.com")]);
    let result = Cwt::decode_payload(&cbor);
    assert!(result.is_ok());
}

#[test]
fn test_empty_map_accepted() {
    let mut cbor = Vec::new();
    cat_token::cbor::to_vec_in_order(&cat_token::cbor::Value::Map(vec![]))
        .map(|v| cbor.extend_from_slice(&v))
        .unwrap();
    let result = Cwt::decode_payload(&cbor);
    assert!(result.is_ok());
}

#[test]
fn test_many_sorted_keys_accepted() {
    // Keys 1 (iss), 2 (sub) in order — valid (uses only text-typed claims)
    let cbor = build_cbor_map(&[(1, "issuer"), (2, "subject")]);
    let result = Cwt::decode_payload(&cbor);
    assert!(result.is_ok());
}

#[test]
fn test_canonical_ordering_positive_before_negative() {
    // RFC 8949 §4.2.1: non-negative (major type 0) sorts before negative (major type 1).
    // Correct canonical order: 0, 1, ..., -1, -2, ...
    let correct_map = cat_token::cbor::Value::Map(vec![
        (
            cat_token::cbor::Value::Integer(1.into()),
            cat_token::cbor::Value::Text("positive".to_string()),
        ),
        (
            cat_token::cbor::Value::Integer((-1_i64).into()),
            cat_token::cbor::Value::Text("negative".to_string()),
        ),
    ]);
    let mut cbor = Vec::new();
    cat_token::cbor::to_vec_in_order(&correct_map)
        .map(|v| cbor.extend_from_slice(&v))
        .unwrap();
    assert!(Cwt::decode_payload(&cbor).is_ok());

    // Wrong order: negative before positive must be rejected
    let wrong_map = cat_token::cbor::Value::Map(vec![
        (
            cat_token::cbor::Value::Integer((-1_i64).into()),
            cat_token::cbor::Value::Text("negative".to_string()),
        ),
        (
            cat_token::cbor::Value::Integer(1.into()),
            cat_token::cbor::Value::Text("positive".to_string()),
        ),
    ]);
    let mut cbor2 = Vec::new();
    cat_token::cbor::to_vec_in_order(&wrong_map)
        .map(|v| cbor2.extend_from_slice(&v))
        .unwrap();
    assert!(Cwt::decode_payload(&cbor2).is_err());
}

#[test]
fn test_canonical_ordering_multiple_negatives() {
    // RFC 8949 §4.2.1: non-negative keys before negative, ascending within each group
    // Use high custom claim keys to avoid collision with known claims
    let correct_map = cat_token::cbor::Value::Map(vec![
        (
            cat_token::cbor::Value::Integer(1000.into()),
            cat_token::cbor::Value::Integer(0.into()),
        ),
        (
            cat_token::cbor::Value::Integer(1001.into()),
            cat_token::cbor::Value::Integer(1.into()),
        ),
        (
            cat_token::cbor::Value::Integer((-1_i64).into()),
            cat_token::cbor::Value::Integer(2.into()),
        ),
        (
            cat_token::cbor::Value::Integer((-2_i64).into()),
            cat_token::cbor::Value::Integer(3.into()),
        ),
    ]);
    let mut cbor = Vec::new();
    cat_token::cbor::to_vec_in_order(&correct_map)
        .map(|v| cbor.extend_from_slice(&v))
        .unwrap();
    assert!(Cwt::decode_payload(&cbor).is_ok());
}

#[test]
fn test_roundtrip_produces_sorted_keys() {
    let alg = HmacSha256Algorithm::generate_key().unwrap();
    let algorithm = HmacSha256Algorithm::from_secret_key(&alg);

    let token = CatToken::new()
        .with_issuer("test-issuer")
        .with_audience(vec!["test-aud".to_string()])
        .with_subject("test-sub")
        .with_version(1);

    let encoded = encode_token(&token, &algorithm).unwrap();
    // If our encoding produces unsorted keys, decode would reject it
    let decoded = Decoder::with_algorithm(&algorithm)
        .decode(&encoded)
        .unwrap()
        .into_unvalidated_token();
    assert_eq!(decoded.core.iss, Some("test-issuer".to_string()));
    assert_eq!(decoded.cat.catv, Some(1));
}
