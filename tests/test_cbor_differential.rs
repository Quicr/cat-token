// SPDX-FileCopyrightText: Copyright (c) 2022 Quicr
// SPDX-License-Identifier: BSD-2-Clause

//! Differential test of `cat_token::cbor` against `ciborium` as a lenient
//! reference decoder. For any input X:
//!
//! 1. soundness: if we accept X, ciborium accepts X with the same value,
//!    and our encoder reproduces X byte for byte;
//! 2. completeness: if ciborium accepts X and X is exactly the canonical
//!    encoding of what ciborium decoded, we accept X.
//!
//! Inputs are random canonical values plus byte-level mutations of their
//! encodings. Set `CBOR_DIFF_ITERS` for a longer run, e.g.
//! `CBOR_DIFF_ITERS=2000000 cargo test --release --test test_cbor_differential`.

use cat_token::cbor::{self, Integer, Value};

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        // splitmix64
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    fn chance(&mut self, one_in: u64) -> bool {
        self.below(one_in) == 0
    }
}

const BOUNDARIES: &[u64] = &[
    0,
    1,
    23,
    24,
    25,
    255,
    256,
    65535,
    65536,
    0xffff_ffff,
    0x1_0000_0000,
    u64::MAX,
];

fn gen_u64(r: &mut Rng) -> u64 {
    match r.below(4) {
        0 => BOUNDARIES[r.below(BOUNDARIES.len() as u64) as usize],
        1 => r.below(30),
        2 => r.below(70_000),
        _ => r.next() >> r.below(64),
    }
}

fn gen_float(r: &mut Rng) -> f64 {
    let f = match r.below(6) {
        0 => [
            0.0,
            -0.0,
            1.0,
            -1.5,
            65504.0,
            f64::INFINITY,
            f64::NEG_INFINITY,
            5.960464477539063e-8,
        ][r.below(8) as usize],
        1 => f64::from(f32::from_bits(r.next() as u32)),
        2 => (r.below(2048) as f64 - 1024.0) / 64.0,
        3 => r.below(1 << 20) as f64 * 2f64.powi(-30),
        _ => f64::from_bits(r.next()),
    };
    if f.is_nan() { 0.25 } else { f }
}

fn gen_text(r: &mut Rng) -> String {
    let len = if r.chance(20) {
        24 + r.below(300)
    } else {
        r.below(8)
    };
    (0..len)
        .map(|_| match r.below(4) {
            0 => char::from_u32(0x80 + r.below(0x780) as u32).unwrap_or('x'),
            1 => char::from_u32(0x1_0000 + r.below(0x1000) as u32).unwrap_or('y'),
            _ => (b'a' + r.below(26) as u8) as char,
        })
        .collect()
}

fn gen_bytes(r: &mut Rng) -> Vec<u8> {
    let len = if r.chance(20) {
        24 + r.below(300)
    } else {
        r.below(8)
    };
    (0..len).map(|_| r.next() as u8).collect()
}

fn gen_key(r: &mut Rng) -> Value {
    match r.below(3) {
        0 => gen_int(r),
        1 => Value::Bytes(gen_bytes(r)),
        _ => Value::Text(gen_text(r)),
    }
}

fn gen_int(r: &mut Rng) -> Value {
    let n = gen_u64(r);
    if r.chance(2) {
        Value::Integer(n.into())
    } else {
        Value::Integer(Integer::try_from(-1 - i128::from(n)).unwrap())
    }
}

fn gen_value(r: &mut Rng, depth: u32) -> Value {
    let leaf = depth >= 4 || r.chance(2);
    match if leaf { r.below(7) } else { 7 + r.below(3) } {
        0 | 1 => gen_int(r),
        2 => Value::Bytes(gen_bytes(r)),
        3 => Value::Text(gen_text(r)),
        4 => Value::Float(gen_float(r)),
        5 => Value::Bool(r.chance(2)),
        6 => Value::Null,
        7 => Value::Array((0..r.below(6)).map(|_| gen_value(r, depth + 1)).collect()),
        8 => Value::Map(
            (0..r.below(6))
                .map(|_| (gen_key(r), gen_value(r, depth + 1)))
                .collect(),
        ),
        _ => Value::Tag(gen_u64(r), Box::new(gen_value(r, depth + 1))),
    }
}

/// ciborium's value model → ours. `None` for values we cannot represent.
fn from_ciborium(v: ciborium::Value) -> Option<Value> {
    use ciborium::Value as C;
    Some(match v {
        C::Integer(i) => Value::Integer(Integer::try_from(i128::from(i)).ok()?),
        C::Bytes(b) => Value::Bytes(b),
        C::Float(f) => Value::Float(f),
        C::Text(t) => Value::Text(t),
        C::Bool(b) => Value::Bool(b),
        C::Null => Value::Null,
        C::Tag(t, inner) => Value::Tag(t, Box::new(from_ciborium(*inner)?)),
        C::Array(a) => Value::Array(a.into_iter().map(from_ciborium).collect::<Option<_>>()?),
        C::Map(m) => Value::Map(
            m.into_iter()
                .map(|(k, v)| Some((from_ciborium(k)?, from_ciborium(v)?)))
                .collect::<Option<_>>()?,
        ),
        _ => return None,
    })
}

fn ciborium_decode(x: &[u8]) -> Option<ciborium::Value> {
    let mut cursor = std::io::Cursor::new(x);
    let v: ciborium::Value = ciborium::de::from_reader(&mut cursor).ok()?;
    (cursor.position() as usize == x.len()).then_some(v)
}

/// ciborium folds bignum tags 2/3 into plain integers; skip value equality
/// for inputs that carry them.
fn has_bignum_tag(v: &Value) -> bool {
    match v {
        Value::Tag(2 | 3, _) => true,
        Value::Tag(_, inner) => has_bignum_tag(inner),
        Value::Array(a) => a.iter().any(has_bignum_tag),
        Value::Map(m) => m
            .iter()
            .any(|(k, v)| has_bignum_tag(k) || has_bignum_tag(v)),
        _ => false,
    }
}

fn depth(v: &Value) -> usize {
    match v {
        Value::Tag(_, inner) => 1 + depth(inner),
        Value::Array(a) => 1 + a.iter().map(depth).max().unwrap_or(0),
        Value::Map(m) => {
            1 + m
                .iter()
                .map(|(k, v)| depth(k).max(depth(v)))
                .max()
                .unwrap_or(0)
        }
        _ => 0,
    }
}

fn check(x: &[u8], stats: &mut [usize; 3]) {
    let ours = cbor::from_slice(x);
    if let Ok(v) = &ours {
        stats[0] += 1;
        assert_eq!(
            cbor::to_vec(v).unwrap(),
            x,
            "accepted input is not a fixed point: {x:02x?}"
        );
        let reference =
            ciborium_decode(x).unwrap_or_else(|| panic!("we accept but ciborium rejects {x:02x?}"));
        if !has_bignum_tag(v) {
            let reference = from_ciborium(reference).expect("representable");
            assert_eq!(
                cbor::to_vec_in_order(&reference).unwrap(),
                x,
                "value differs from ciborium's for {x:02x?}"
            );
        }
    }
    if let Some(reference) = ciborium_decode(x).and_then(from_ciborium) {
        stats[1] += 1;
        if cbor::to_vec(&reference).ok().as_deref() == Some(x)
            && depth(&reference) <= cbor::DEFAULT_MAX_DEPTH
        {
            stats[2] += 1;
            assert!(ours.is_ok(), "canonical input rejected: {x:02x?}: {ours:?}");
        }
    }
}

fn mutate(r: &mut Rng, x: &mut Vec<u8>) {
    let len = x.len();
    match r.below(7) {
        0 if len > 0 => {
            let i = r.below(len as u64) as usize;
            x[i] ^= 1 << r.below(8);
        }
        1 if len > 0 => {
            let i = r.below(len as u64) as usize;
            x[i] = r.next() as u8;
        }
        2 => {
            let i = r.below(len as u64 + 1) as usize;
            x.insert(i, r.next() as u8);
        }
        3 if len > 0 => {
            x.remove(r.below(len as u64) as usize);
        }
        4 if len > 0 => x.truncate(r.below(len as u64) as usize),
        5 if len > 1 => {
            // Swap two adjacent bytes (reorders small map keys).
            let i = r.below(len as u64 - 1) as usize;
            x.swap(i, i + 1);
        }
        _ => {
            // Replace a head byte with an equivalent wider form.
            if let Some(i) = (0..len).find(|&i| x[i] & 0x1f < 24 && r.chance(3)) {
                let (m, v) = (x[i] & 0xe0, x[i] & 0x1f);
                x.splice(i..=i, [m | 24, v]);
            }
        }
    }
}

#[test]
fn differential_against_ciborium() {
    let iters: usize = std::env::var("CBOR_DIFF_ITERS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(20_000);
    let mut r = Rng(0x5eed_cafe_f00d_0001);
    let mut stats = [0usize; 3];
    let mut generated = 0;
    for _ in 0..iters {
        let v = gen_value(&mut r, 0);
        let Ok(enc) = cbor::to_vec(&v) else {
            // Random map keys collided; nothing to test.
            continue;
        };
        generated += 1;
        let back = cbor::from_slice(&enc).expect("our own output must decode");
        assert_eq!(cbor::to_vec(&back).unwrap(), enc);
        check(&enc, &mut stats);

        let mut m = enc.clone();
        for _ in 0..1 + r.below(3) {
            mutate(&mut r, &mut m);
        }
        check(&m, &mut stats);
    }
    // Random short byte strings.
    for _ in 0..iters {
        let x: Vec<u8> = (0..r.below(12)).map(|_| r.next() as u8).collect();
        check(&x, &mut stats);
    }
    eprintln!(
        "generated {generated} values; accepted {} inputs; ciborium accepted {}, of which {} canonical",
        stats[0], stats[1], stats[2]
    );
    assert!(generated > iters / 2);
    assert!(
        stats[2] > generated,
        "mutations should still yield canonical inputs"
    );
}
