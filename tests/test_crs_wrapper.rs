// Tests for CBOR tag 279 CRS Wrapper support (CTA-5007-B §4.6.15-17).

use cat_token::*;

fn encode_with_crs_tag(
    claim_key: i64,
    crs_id: u64,
    inner_value: cat_token::cbor::Value,
) -> Vec<u8> {
    let map = cat_token::cbor::Value::Map(vec![(
        cat_token::cbor::Value::Integer(claim_key.into()),
        cat_token::cbor::Value::Tag(
            279,
            Box::new(cat_token::cbor::Value::Array(vec![
                cat_token::cbor::Value::Integer(crs_id.into()),
                inner_value,
            ])),
        ),
    )]);
    let mut buf = Vec::new();
    cat_token::cbor::to_vec_in_order(&map)
        .map(|v| buf.extend_from_slice(&v))
        .unwrap();
    buf
}

#[test]
fn test_catgeocoord_with_wgs84_crs_wrapper() {
    let coord_array = cat_token::cbor::Value::Array(vec![cat_token::cbor::Value::Array(vec![
        cat_token::cbor::Value::Float(37.7749),
        cat_token::cbor::Value::Float(-122.4194),
        cat_token::cbor::Value::Integer(500.into()),
    ])]);

    let cbor = encode_with_crs_tag(CLAIM_CATGEOCOORD, 0, coord_array);
    let token = Cwt::decode_payload(&cbor).unwrap();

    let coords = token.cat.catgeocoord.unwrap();
    assert_eq!(coords.len(), 1);
    assert!((coords[0].lat - 37.7749).abs() < 0.001);
    assert!((coords[0].lon - (-122.4194)).abs() < 0.001);
    assert_eq!(coords[0].radius, 500);
}

#[test]
fn test_catgeocoord_rejects_unsupported_crs() {
    let coord_array = cat_token::cbor::Value::Array(vec![cat_token::cbor::Value::Array(vec![
        cat_token::cbor::Value::Float(37.7749),
        cat_token::cbor::Value::Float(-122.4194),
        cat_token::cbor::Value::Integer(500.into()),
    ])]);

    let cbor = encode_with_crs_tag(CLAIM_CATGEOCOORD, 99, coord_array);
    let result = Cwt::decode_payload(&cbor);
    assert!(result.is_err());
    match result {
        Err(CatError::InvalidClaimValue(msg)) => {
            assert!(msg.contains("Unsupported CRS"), "Error: {msg}");
        }
        other => panic!("Expected InvalidClaimValue, got: {other:?}"),
    }
}

#[test]
fn test_geohash_with_wgs84_crs_wrapper() {
    let geohash_val = cat_token::cbor::Value::Text("9q8yyk".to_string());
    let cbor = encode_with_crs_tag(CLAIM_GEOHASH, 0, geohash_val);
    let token = Cwt::decode_payload(&cbor).unwrap();

    assert_eq!(token.cat.geohash, Some(vec!["9q8yyk".to_string()]));
}

#[test]
fn test_geohash_array_with_crs_wrapper() {
    let geohash_arr = cat_token::cbor::Value::Array(vec![
        cat_token::cbor::Value::Text("9q8yyk".to_string()),
        cat_token::cbor::Value::Text("dr5regw".to_string()),
    ]);
    let cbor = encode_with_crs_tag(CLAIM_GEOHASH, 0, geohash_arr);
    let token = Cwt::decode_payload(&cbor).unwrap();

    assert_eq!(
        token.cat.geohash,
        Some(vec!["9q8yyk".to_string(), "dr5regw".to_string()])
    );
}

#[test]
fn test_geohash_rejects_unsupported_crs() {
    let geohash_val = cat_token::cbor::Value::Text("9q8yyk".to_string());
    let cbor = encode_with_crs_tag(CLAIM_GEOHASH, 1, geohash_val);
    let result = Cwt::decode_payload(&cbor);
    assert!(result.is_err());
}

#[test]
fn test_catgeoalt_with_wgs84_crs_wrapper() {
    let alt_arr = cat_token::cbor::Value::Array(vec![
        cat_token::cbor::Value::Float(100.5),
        cat_token::cbor::Value::Float(5.0),
    ]);
    let cbor = encode_with_crs_tag(CLAIM_CATGEOALT, 0, alt_arr);
    let token = Cwt::decode_payload(&cbor).unwrap();

    let alt = token.cat.catgeoalt.unwrap();
    assert!((alt.altitude - 100.5).abs() < 0.001);
    assert!((alt.deviation - 5.0).abs() < 0.001);
}

#[test]
fn test_catgeoalt_rejects_unsupported_crs() {
    let alt_arr = cat_token::cbor::Value::Array(vec![
        cat_token::cbor::Value::Float(100.5),
        cat_token::cbor::Value::Float(5.0),
    ]);
    let cbor = encode_with_crs_tag(CLAIM_CATGEOALT, 42, alt_arr);
    let result = Cwt::decode_payload(&cbor);
    assert!(result.is_err());
}

#[test]
fn test_catgeocoord_without_crs_wrapper_still_works() {
    let token = CatToken::new().with_geo_coordinate(37.7749, -122.4194, 10);

    let cwt = Cwt::new(-7, token);
    let encoded = cwt.encode_payload().unwrap();
    let decoded = Cwt::decode_payload(&encoded).unwrap();

    let coords = decoded.cat.catgeocoord.unwrap();
    assert!((coords[0].lat - 37.7749).abs() < 0.001);
}

#[test]
fn test_crs_wrapper_invalid_structure() {
    // tag 279 wrapping a non-array
    let map = cat_token::cbor::Value::Map(vec![(
        cat_token::cbor::Value::Integer(CLAIM_CATGEOCOORD.into()),
        cat_token::cbor::Value::Tag(
            279,
            Box::new(cat_token::cbor::Value::Text("bad".to_string())),
        ),
    )]);
    let mut buf = Vec::new();
    cat_token::cbor::to_vec_in_order(&map)
        .map(|v| buf.extend_from_slice(&v))
        .unwrap();

    let result = Cwt::decode_payload(&buf);
    assert!(result.is_err());
}
