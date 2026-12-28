// SPDX-FileCopyrightText: Copyright (c) 2022 Quicr
// SPDX-License-Identifier: BSD-2-Clause

use cat_token::*;

#[test]
fn test_integer_coord_encoded_as_integer() {
    let key = HmacSha256Algorithm::generate_key().unwrap();
    let alg = HmacSha256Algorithm::from_secret_key(&key);

    let token = CatToken::new().with_geo_coordinate(45.0, 90.0, 0);

    let cose_bytes = encode_token(&token, &alg).unwrap();

    let value: cat_token::cbor::Value = cat_token::cbor::from_slice(cose_bytes.as_slice()).unwrap();
    let arr = match value {
        cat_token::cbor::Value::Tag(17, inner) => match *inner {
            cat_token::cbor::Value::Array(a) => a,
            _ => panic!("expected array"),
        },
        _ => panic!("expected tag"),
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
                if key_val == 317 {
                    // catgeocoord
                    if let cat_token::cbor::Value::Array(zones) = v
                        && let cat_token::cbor::Value::Array(zone) = &zones[0]
                    {
                        assert!(
                            matches!(zone[0], cat_token::cbor::Value::Integer(_)),
                            "45.0 should be encoded as integer, got {:?}",
                            zone[0]
                        );
                        assert!(
                            matches!(zone[1], cat_token::cbor::Value::Integer(_)),
                            "90.0 should be encoded as integer, got {:?}",
                            zone[1]
                        );
                        return;
                    }
                }
            }
        }
        panic!("catgeocoord not found");
    }
}

#[test]
fn test_fractional_coord_encoded_as_float() {
    let key = HmacSha256Algorithm::generate_key().unwrap();
    let alg = HmacSha256Algorithm::from_secret_key(&key);

    let token = CatToken::new().with_geo_coordinate(45.5, 90.25, 0);

    let cose_bytes = encode_token(&token, &alg).unwrap();

    let value: cat_token::cbor::Value = cat_token::cbor::from_slice(cose_bytes.as_slice()).unwrap();
    let arr = match value {
        cat_token::cbor::Value::Tag(17, inner) => match *inner {
            cat_token::cbor::Value::Array(a) => a,
            _ => panic!("expected array"),
        },
        _ => panic!("expected tag"),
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
                if key_val == 317
                    && let cat_token::cbor::Value::Array(zones) = v
                    && let cat_token::cbor::Value::Array(zone) = &zones[0]
                {
                    assert!(
                        matches!(zone[0], cat_token::cbor::Value::Float(_)),
                        "45.5 should be float"
                    );
                    return;
                }
            }
        }
    }
}

#[test]
fn test_integer_coords_roundtrip() {
    let key = HmacSha256Algorithm::generate_key().unwrap();
    let alg = HmacSha256Algorithm::from_secret_key(&key);

    let token = CatToken::new().with_geo_coordinate(45.0, -90.0, 1000);

    let encoded = encode_token(&token, &alg).unwrap();
    let decoded = Decoder::with_algorithm(&alg)
        .decode(&encoded)
        .unwrap()
        .into_unvalidated_token();
    let coords = decoded.cat.catgeocoord.unwrap();
    assert_eq!(coords[0].lat, 45.0);
    assert_eq!(coords[0].lon, -90.0);
}
