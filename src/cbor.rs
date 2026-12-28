// SPDX-FileCopyrightText: Copyright (c) 2022 Quicr
// SPDX-License-Identifier: BSD-2-Clause

//! Strict, deterministic CBOR codec used for every CWT / COSE structure.
//!
//! The decoder accepts **only** RFC 8949 §4.2.1 *core deterministic*
//! encodings, so every accepted value has exactly one byte representation:
//!
//! - integer arguments, lengths and tag numbers use the shortest form;
//! - floats use the shortest of half / single / double that preserves the
//!   value exactly (NaN is rejected outright);
//! - indefinite-length strings, arrays and maps are rejected;
//! - map keys appear in strictly ascending bytewise order of their
//!   encodings, which also rules out duplicate keys;
//! - map keys are integers, byte strings or text strings (the COSE/CWT
//!   label space); container, tag, float and simple keys are rejected;
//! - the only simple values are `false`, `true` and `null`;
//! - text strings must be valid UTF-8;
//! - nesting is bounded and a buffer must hold exactly one item.
//!
//! Because the accepted form is unique, [`to_vec`] of a decoded [`Value`]
//! reproduces the input bytes exactly. Downstream code may therefore treat
//! the bytes of a token this crate accepted as its identity.
//!
//! The encoder ([`to_vec`]) always emits the deterministic form: it sorts map
//! entries by encoded key and rejects duplicate keys. [`to_vec_in_order`]
//! keeps map entries in the given order and exists to build interop or
//! negative test vectors; its output is not guaranteed to decode.
//!
//! Decoding is a single pass over a borrowed slice. Every length is checked
//! against the bytes that remain before anything is allocated, so a hostile
//! header cannot request more memory than the input could ever fill.

use crate::CatError;
use std::cmp::Ordering;

/// Default maximum container nesting (arrays, maps and tags) accepted by
/// [`from_slice`].
pub const DEFAULT_MAX_DEPTH: usize = 32;

/// Nesting cap for the encoder. It only guards the stack against a
/// pathological caller-built [`Value`]; anything deeper than
/// [`DEFAULT_MAX_DEPTH`] will not decode anyway.
const MAX_ENCODE_DEPTH: usize = 256;

const MAJOR_UINT: u8 = 0;
const MAJOR_NINT: u8 = 1;
const MAJOR_BYTES: u8 = 2;
const MAJOR_TEXT: u8 = 3;
const MAJOR_ARRAY: u8 = 4;
const MAJOR_MAP: u8 = 5;
const MAJOR_TAG: u8 = 6;
const MAJOR_SIMPLE: u8 = 7;

/// A CBOR integer in the range CBOR can carry: `-2^64 ..= 2^64 - 1`.
///
/// The range is enforced on construction, so every `Integer` encodes.
/// Convert with `From` / `TryFrom` to and from the primitive integer types.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Integer(i128);

impl Integer {
    /// Smallest CBOR integer, `-2^64`.
    pub const MIN: Integer = Integer(-(1i128 << 64));
    /// Largest CBOR integer, `2^64 - 1`.
    pub const MAX: Integer = Integer(u64::MAX as i128);
}

macro_rules! integer_from {
    ($($t:ty),*) => {$(
        impl From<$t> for Integer {
            #[inline]
            fn from(v: $t) -> Self {
                Integer(v as i128)
            }
        }
    )*};
}
integer_from!(u8, u16, u32, u64, i8, i16, i32, i64);

macro_rules! integer_try_into {
    ($($t:ty),*) => {$(
        impl TryFrom<Integer> for $t {
            type Error = std::num::TryFromIntError;
            #[inline]
            fn try_from(v: Integer) -> Result<Self, Self::Error> {
                <$t>::try_from(v.0)
            }
        }
    )*};
}
integer_try_into!(u8, u16, u32, u64, u128, usize, i8, i16, i32, i64, isize);

impl From<Integer> for i128 {
    #[inline]
    fn from(v: Integer) -> Self {
        v.0
    }
}

/// Error returned when a value lies outside the CBOR integer range.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IntegerOutOfRange;

impl std::fmt::Display for IntegerOutOfRange {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("integer outside the CBOR range -2^64..=2^64-1")
    }
}

impl std::error::Error for IntegerOutOfRange {}

impl TryFrom<i128> for Integer {
    type Error = IntegerOutOfRange;
    fn try_from(v: i128) -> Result<Self, Self::Error> {
        if (Integer::MIN.0..=Integer::MAX.0).contains(&v) {
            Ok(Integer(v))
        } else {
            Err(IntegerOutOfRange)
        }
    }
}

impl TryFrom<u128> for Integer {
    type Error = IntegerOutOfRange;
    fn try_from(v: u128) -> Result<Self, Self::Error> {
        u64::try_from(v)
            .map(Integer::from)
            .map_err(|_| IntegerOutOfRange)
    }
}

/// A decoded CBOR data item.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub enum Value {
    /// Major types 0 and 1.
    Integer(Integer),
    /// Major type 2.
    Bytes(Vec<u8>),
    /// Major type 7, half / single / double precision.
    Float(f64),
    /// Major type 3.
    Text(String),
    /// Simple values 20 and 21.
    Bool(bool),
    /// Simple value 22.
    Null,
    /// Major type 6: tag number and the tagged item.
    Tag(u64, Box<Value>),
    /// Major type 4.
    Array(Vec<Value>),
    /// Major type 5, as entries in wire order.
    Map(Vec<(Value, Value)>),
}

/// Serializes through serde's data model, e.g. for JSON debugging output.
/// Integers become `u64` / `i64` (`i128` beyond that), byte strings become
/// serde bytes, and a tag becomes the map `{"tag": n, "value": v}`.
impl serde::Serialize for Value {
    fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::{SerializeMap, SerializeSeq};
        match self {
            Value::Integer(Integer(i)) => {
                if let Ok(u) = u64::try_from(*i) {
                    s.serialize_u64(u)
                } else if let Ok(n) = i64::try_from(*i) {
                    s.serialize_i64(n)
                } else {
                    s.serialize_i128(*i)
                }
            }
            Value::Bytes(b) => s.serialize_bytes(b),
            Value::Float(f) => s.serialize_f64(*f),
            Value::Text(t) => s.serialize_str(t),
            Value::Bool(b) => s.serialize_bool(*b),
            Value::Null => s.serialize_unit(),
            Value::Tag(tag, inner) => {
                let mut m = s.serialize_map(Some(2))?;
                m.serialize_entry("tag", tag)?;
                m.serialize_entry("value", inner)?;
                m.end()
            }
            Value::Array(items) => {
                let mut seq = s.serialize_seq(Some(items.len()))?;
                for item in items {
                    seq.serialize_element(item)?;
                }
                seq.end()
            }
            Value::Map(entries) => {
                let mut m = s.serialize_map(Some(entries.len()))?;
                for (k, v) in entries {
                    m.serialize_entry(k, v)?;
                }
                m.end()
            }
        }
    }
}

/// Why a CBOR buffer or value was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CborError {
    Truncated,
    TrailingBytes,
    NonCanonical(&'static str),
    Unsupported(&'static str),
    InvalidUtf8,
    DepthExceeded,
    DuplicateKey,
    UnsortedKeys,
    InvalidKeyType,
    /// Well-formed item of a different major type than the caller expected.
    TypeMismatch,
}

impl std::fmt::Display for CborError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CborError::Truncated => f.write_str("truncated CBOR item"),
            CborError::TrailingBytes => f.write_str("trailing bytes after CBOR item"),
            CborError::NonCanonical(what) => {
                write!(f, "non-deterministic CBOR encoding: {what}")
            }
            CborError::Unsupported(what) => write!(f, "unsupported CBOR: {what}"),
            CborError::InvalidUtf8 => f.write_str("CBOR text string is not valid UTF-8"),
            CborError::DepthExceeded => f.write_str("CBOR nesting depth exceeds limit"),
            CborError::DuplicateKey => f.write_str("Duplicate map key"),
            CborError::UnsortedKeys => {
                f.write_str("Map keys not in deterministic order per RFC 8949 §4.2.1")
            }
            CborError::InvalidKeyType => {
                f.write_str("CBOR map keys must be integers, byte strings or text strings")
            }
            CborError::TypeMismatch => f.write_str("unexpected CBOR major type"),
        }
    }
}

impl From<CborError> for CatError {
    fn from(e: CborError) -> Self {
        CatError::InvalidCbor(e.to_string())
    }
}

/// Error mapping for fixed-shape envelopes (COSE structures): a
/// well-formed item of the wrong type is a token-format error, anything
/// else is a CBOR error.
pub(crate) fn structure_err(e: CborError) -> CatError {
    match e {
        CborError::TypeMismatch => CatError::InvalidTokenFormat,
        other => other.into(),
    }
}

type Result<T, E = CborError> = std::result::Result<T, E>;

// --- Public entry points --------------------------------------------------

/// Decode exactly one deterministic CBOR item from `bytes`, nesting at most
/// [`DEFAULT_MAX_DEPTH`] containers deep.
pub fn from_slice(bytes: &[u8]) -> Result<Value, CatError> {
    from_slice_with_max_depth(bytes, DEFAULT_MAX_DEPTH)
}

/// Decode exactly one deterministic CBOR item from `bytes`, nesting at most
/// `max_depth` containers (arrays, maps, tags) deep.
pub fn from_slice_with_max_depth(bytes: &[u8], max_depth: usize) -> Result<Value, CatError> {
    let mut d = Decoder::new(bytes);
    let v = d.value(0, max_depth)?;
    d.finish()?;
    Ok(v)
}

/// Encode `value` in deterministic form (RFC 8949 §4.2.1).
///
/// Map entries are sorted by encoded key. Fails on duplicate map keys, on
/// keys that are not integers / byte strings / text strings, on NaN, and on
/// nesting deeper than 256 levels.
pub fn to_vec(value: &Value) -> Result<Vec<u8>, CatError> {
    let mut out = Vec::with_capacity(64);
    encode(&mut out, value, 0, true)?;
    Ok(out)
}

/// Encode `value` with shortest-form heads and floats but map entries in
/// the order given, duplicates and any key type included. NaN is written
/// as `0xf97e00`.
///
/// For building interop and negative test vectors. The output is rejected
/// by [`from_slice`] unless the maps happen to be in deterministic order.
pub fn to_vec_in_order(value: &Value) -> Result<Vec<u8>, CatError> {
    let mut out = Vec::with_capacity(64);
    encode(&mut out, value, 0, false)?;
    Ok(out)
}

/// Check that `bytes` is exactly one deterministic CBOR item without
/// building a [`Value`].
pub(crate) fn validate(bytes: &[u8], max_depth: usize) -> Result<(), CatError> {
    let mut d = Decoder::new(bytes);
    d.skip(0, max_depth)?;
    d.finish()?;
    Ok(())
}

// --- Decoder --------------------------------------------------------------

/// Zero-copy cursor over a CBOR buffer. Every read enforces the
/// deterministic encoding rules; strings come back as borrowed slices.
pub(crate) struct Decoder<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Decoder<'a> {
    pub(crate) fn new(buf: &'a [u8]) -> Self {
        Decoder { buf, pos: 0 }
    }

    #[inline]
    fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    #[inline]
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if n > self.remaining() {
            return Err(CborError::Truncated);
        }
        let s = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }

    #[inline]
    fn take_array<const N: usize>(&mut self) -> Result<[u8; N]> {
        let s = self.take(N)?;
        let mut a = [0u8; N];
        a.copy_from_slice(s);
        Ok(a)
    }

    /// Read an initial byte and its argument: `(major, additional, argument)`.
    /// Rejects non-shortest arguments (except the float bit patterns of
    /// major type 7), reserved additional-information values and
    /// indefinite lengths.
    #[inline]
    fn head(&mut self) -> Result<(u8, u8, u64)> {
        let ib = *self.buf.get(self.pos).ok_or(CborError::Truncated)?;
        self.pos += 1;
        let major = ib >> 5;
        let ai = ib & 0x1f;
        let arg = match ai {
            0..=23 => u64::from(ai),
            24 => {
                let v = u64::from(self.take_array::<1>()?[0]);
                if v < 24 && major != MAJOR_SIMPLE {
                    return Err(CborError::NonCanonical("argument not in shortest form"));
                }
                v
            }
            25 => {
                let v = u64::from(u16::from_be_bytes(self.take_array()?));
                if v <= 0xff && major != MAJOR_SIMPLE {
                    return Err(CborError::NonCanonical("argument not in shortest form"));
                }
                v
            }
            26 => {
                let v = u64::from(u32::from_be_bytes(self.take_array()?));
                if v <= 0xffff && major != MAJOR_SIMPLE {
                    return Err(CborError::NonCanonical("argument not in shortest form"));
                }
                v
            }
            27 => {
                let v = u64::from_be_bytes(self.take_array()?);
                if v <= 0xffff_ffff && major != MAJOR_SIMPLE {
                    return Err(CborError::NonCanonical("argument not in shortest form"));
                }
                v
            }
            28..=30 => return Err(CborError::Unsupported("reserved additional information")),
            _ => {
                return Err(if major == MAJOR_SIMPLE {
                    CborError::Unsupported("unexpected break")
                } else {
                    CborError::Unsupported("indefinite-length item")
                });
            }
        };
        Ok((major, ai, arg))
    }

    /// Validate a string / container length against the remaining input.
    /// `min_item_bytes` is the smallest number of bytes each counted unit
    /// can occupy, so `count * min_item_bytes` bounds the real size.
    #[inline]
    fn checked_len(&self, arg: u64, min_item_bytes: usize) -> Result<usize> {
        let n = usize::try_from(arg).map_err(|_| CborError::Truncated)?;
        match n.checked_mul(min_item_bytes) {
            Some(bytes) if bytes <= self.remaining() => Ok(n),
            _ => Err(CborError::Truncated),
        }
    }

    #[inline]
    fn expect(&mut self, major: u8) -> Result<u64> {
        let (m, _, arg) = self.head()?;
        if m != major {
            return Err(CborError::TypeMismatch);
        }
        Ok(arg)
    }

    /// Initial byte of the next item, without consuming it.
    #[inline]
    pub(crate) fn peek_byte(&self) -> Option<u8> {
        self.buf.get(self.pos).copied()
    }

    /// Major type of the next item, without consuming it.
    #[inline]
    pub(crate) fn peek_major(&self) -> Option<u8> {
        self.buf.get(self.pos).map(|b| b >> 5)
    }

    pub(crate) fn tag(&mut self) -> Result<u64> {
        self.expect(MAJOR_TAG)
    }

    pub(crate) fn array_len(&mut self) -> Result<usize> {
        let n = self.expect(MAJOR_ARRAY)?;
        self.checked_len(n, 1)
    }

    pub(crate) fn map_len(&mut self) -> Result<usize> {
        let n = self.expect(MAJOR_MAP)?;
        self.checked_len(n, 2)
    }

    pub(crate) fn bytes(&mut self) -> Result<&'a [u8]> {
        let n = self.expect(MAJOR_BYTES)?;
        let n = self.checked_len(n, 1)?;
        self.take(n)
    }

    pub(crate) fn text(&mut self) -> Result<&'a str> {
        let n = self.expect(MAJOR_TEXT)?;
        let n = self.checked_len(n, 1)?;
        std::str::from_utf8(self.take(n)?).map_err(|_| CborError::InvalidUtf8)
    }

    /// Fail unless the whole buffer has been consumed.
    pub(crate) fn finish(&self) -> Result<()> {
        if self.pos == self.buf.len() {
            Ok(())
        } else {
            Err(CborError::TrailingBytes)
        }
    }

    /// Decode one item. `depth` is the number of containers enclosing it.
    pub(crate) fn value(&mut self, depth: usize, max_depth: usize) -> Result<Value> {
        Ok(self.item::<true>(depth, max_depth)?.unwrap_or(Value::Null))
    }

    /// Validate and step over one item without allocating.
    pub(crate) fn skip(&mut self, depth: usize, max_depth: usize) -> Result<()> {
        self.item::<false>(depth, max_depth).map(drop)
    }

    /// Shared decode / skip path, so both enforce identical rules. With
    /// `BUILD = false` nothing is allocated and `None` is returned.
    fn item<const BUILD: bool>(&mut self, depth: usize, max_depth: usize) -> Result<Option<Value>> {
        let (major, ai, arg) = self.head()?;
        let v = match major {
            MAJOR_UINT => BUILD.then(|| Value::Integer(Integer(i128::from(arg)))),
            MAJOR_NINT => BUILD.then(|| Value::Integer(Integer(-1 - i128::from(arg)))),
            MAJOR_BYTES => {
                let n = self.checked_len(arg, 1)?;
                let b = self.take(n)?;
                BUILD.then(|| Value::Bytes(b.to_vec()))
            }
            MAJOR_TEXT => {
                let n = self.checked_len(arg, 1)?;
                let s = std::str::from_utf8(self.take(n)?).map_err(|_| CborError::InvalidUtf8)?;
                BUILD.then(|| Value::Text(s.to_owned()))
            }
            MAJOR_ARRAY => {
                if depth >= max_depth {
                    return Err(CborError::DepthExceeded);
                }
                let n = self.checked_len(arg, 1)?;
                let mut items = Vec::with_capacity(if BUILD { n } else { 0 });
                for _ in 0..n {
                    if let Some(v) = self.item::<BUILD>(depth + 1, max_depth)? {
                        items.push(v);
                    }
                }
                BUILD.then_some(Value::Array(items))
            }
            MAJOR_MAP => {
                if depth >= max_depth {
                    return Err(CborError::DepthExceeded);
                }
                let n = self.checked_len(arg, 2)?;
                let mut entries = Vec::with_capacity(if BUILD { n } else { 0 });
                let mut prev_key: &[u8] = &[];
                for i in 0..n {
                    let key_start = self.pos;
                    if !matches!(self.peek_major(), Some(0..=3)) {
                        return Err(CborError::InvalidKeyType);
                    }
                    let k = self.item::<BUILD>(depth + 1, max_depth)?;
                    let key = &self.buf[key_start..self.pos];
                    // Keys are canonical, so equal values have equal bytes
                    // and bytewise order is the RFC 8949 §4.2.1 order.
                    if i > 0 {
                        match prev_key.cmp(key) {
                            Ordering::Less => {}
                            Ordering::Equal => return Err(CborError::DuplicateKey),
                            Ordering::Greater => return Err(CborError::UnsortedKeys),
                        }
                    }
                    prev_key = key;
                    let v = self.item::<BUILD>(depth + 1, max_depth)?;
                    if let (Some(k), Some(v)) = (k, v) {
                        entries.push((k, v));
                    }
                }
                BUILD.then_some(Value::Map(entries))
            }
            MAJOR_TAG => {
                if depth >= max_depth {
                    return Err(CborError::DepthExceeded);
                }
                let inner = self.item::<BUILD>(depth + 1, max_depth)?;
                inner.map(|v| Value::Tag(arg, Box::new(v)))
            }
            _ => match ai {
                20 => BUILD.then_some(Value::Bool(false)),
                21 => BUILD.then_some(Value::Bool(true)),
                22 => BUILD.then_some(Value::Null),
                23 => return Err(CborError::Unsupported("undefined")),
                25 => {
                    let f = f16_bits_to_f64(arg as u16);
                    if f.is_nan() {
                        return Err(CborError::Unsupported("NaN"));
                    }
                    BUILD.then_some(Value::Float(f))
                }
                26 => {
                    let f = f32::from_bits(arg as u32);
                    if f.is_nan() {
                        return Err(CborError::Unsupported("NaN"));
                    }
                    if f32_to_f16_exact(f).is_some() {
                        return Err(CborError::NonCanonical("float not in shortest form"));
                    }
                    BUILD.then_some(Value::Float(f64::from(f)))
                }
                27 => {
                    let f = f64::from_bits(arg);
                    if f.is_nan() {
                        return Err(CborError::Unsupported("NaN"));
                    }
                    if f64_fits_f32(f) {
                        return Err(CborError::NonCanonical("float not in shortest form"));
                    }
                    BUILD.then_some(Value::Float(f))
                }
                _ => return Err(CborError::Unsupported("simple value")),
            },
        };
        Ok(v)
    }
}

// --- Encoder --------------------------------------------------------------

/// Append a head in shortest form.
#[inline]
pub(crate) fn write_head(out: &mut Vec<u8>, major: u8, arg: u64) {
    let m = major << 5;
    if arg < 24 {
        out.push(m | arg as u8);
    } else if arg <= 0xff {
        out.extend_from_slice(&[m | 24, arg as u8]);
    } else if arg <= 0xffff {
        out.push(m | 25);
        out.extend_from_slice(&(arg as u16).to_be_bytes());
    } else if arg <= 0xffff_ffff {
        out.push(m | 26);
        out.extend_from_slice(&(arg as u32).to_be_bytes());
    } else {
        out.push(m | 27);
        out.extend_from_slice(&arg.to_be_bytes());
    }
}

/// Size in bytes of a shortest-form head carrying `arg`.
#[inline]
pub(crate) fn head_len(arg: u64) -> usize {
    match arg {
        0..=23 => 1,
        24..=0xff => 2,
        0x100..=0xffff => 3,
        0x1_0000..=0xffff_ffff => 5,
        _ => 9,
    }
}

#[inline]
pub(crate) fn write_array_header(out: &mut Vec<u8>, len: usize) {
    write_head(out, MAJOR_ARRAY, len as u64);
}

#[inline]
pub(crate) fn write_tag(out: &mut Vec<u8>, tag: u64) {
    write_head(out, MAJOR_TAG, tag);
}

#[inline]
pub(crate) fn write_bytes(out: &mut Vec<u8>, b: &[u8]) {
    write_head(out, MAJOR_BYTES, b.len() as u64);
    out.extend_from_slice(b);
}

#[inline]
pub(crate) fn write_text(out: &mut Vec<u8>, s: &str) {
    write_head(out, MAJOR_TEXT, s.len() as u64);
    out.extend_from_slice(s.as_bytes());
}

fn write_float(out: &mut Vec<u8>, f: f64, canonical: bool) -> Result<()> {
    if f.is_nan() {
        if canonical {
            return Err(CborError::Unsupported("NaN"));
        }
        out.extend_from_slice(&[0xf9, 0x7e, 0x00]);
        return Ok(());
    }
    if let Some(h) = f64_to_f16_exact(f) {
        out.push(0xf9);
        out.extend_from_slice(&h.to_be_bytes());
    } else if f64_fits_f32(f) {
        out.push(0xfa);
        out.extend_from_slice(&(f as f32).to_bits().to_be_bytes());
    } else {
        out.push(0xfb);
        out.extend_from_slice(&f.to_bits().to_be_bytes());
    }
    Ok(())
}

fn encode(out: &mut Vec<u8>, v: &Value, depth: usize, canonical: bool) -> Result<()> {
    match v {
        Value::Integer(Integer(i)) => {
            if *i >= 0 {
                write_head(out, MAJOR_UINT, *i as u64);
            } else {
                write_head(out, MAJOR_NINT, (-1 - *i) as u64);
            }
        }
        Value::Bytes(b) => write_bytes(out, b),
        Value::Text(s) => write_text(out, s),
        Value::Float(f) => write_float(out, *f, canonical)?,
        Value::Bool(false) => out.push(0xf4),
        Value::Bool(true) => out.push(0xf5),
        Value::Null => out.push(0xf6),
        Value::Tag(tag, inner) => {
            if depth >= MAX_ENCODE_DEPTH {
                return Err(CborError::DepthExceeded);
            }
            write_head(out, MAJOR_TAG, *tag);
            encode(out, inner, depth + 1, canonical)?;
        }
        Value::Array(items) => {
            if depth >= MAX_ENCODE_DEPTH {
                return Err(CborError::DepthExceeded);
            }
            write_array_header(out, items.len());
            for item in items {
                encode(out, item, depth + 1, canonical)?;
            }
        }
        Value::Map(entries) => {
            if depth >= MAX_ENCODE_DEPTH {
                return Err(CborError::DepthExceeded);
            }
            write_head(out, MAJOR_MAP, entries.len() as u64);
            if canonical {
                encode_map_canonical(out, entries, depth)?;
            } else {
                for (k, v) in entries {
                    encode(out, k, depth + 1, false)?;
                    encode(out, v, depth + 1, false)?;
                }
            }
        }
    }
    Ok(())
}

/// Encode map entries in bytewise order of their encoded keys. Entries are
/// written in place first; only if they turn out unsorted are they sliced
/// back out and reassembled, so the common already-sorted case costs one
/// extra key comparison per entry.
fn encode_map_canonical(out: &mut Vec<u8>, entries: &[(Value, Value)], depth: usize) -> Result<()> {
    let body_start = out.len();
    // (key_start, key_end, entry_end) as absolute offsets into `out`.
    let mut spans: Vec<(usize, usize, usize)> = Vec::with_capacity(entries.len());
    let mut sorted = true;
    for (k, v) in entries {
        if !matches!(k, Value::Integer(_) | Value::Bytes(_) | Value::Text(_)) {
            return Err(CborError::InvalidKeyType);
        }
        let ks = out.len();
        encode(out, k, depth + 1, true)?;
        let ke = out.len();
        encode(out, v, depth + 1, true)?;
        if let Some(&(ps, pe, _)) = spans.last() {
            match out[ps..pe].cmp(&out[ks..ke]) {
                Ordering::Less => {}
                Ordering::Equal => return Err(CborError::DuplicateKey),
                Ordering::Greater => sorted = false,
            }
        }
        spans.push((ks, ke, out.len()));
    }
    if sorted {
        return Ok(());
    }
    let body = out.split_off(body_start);
    let at = |o: usize| o - body_start;
    spans.sort_unstable_by(|a, b| body[at(a.0)..at(a.1)].cmp(&body[at(b.0)..at(b.1)]));
    for pair in spans.windows(2) {
        if body[at(pair[0].0)..at(pair[0].1)] == body[at(pair[1].0)..at(pair[1].1)] {
            return Err(CborError::DuplicateKey);
        }
    }
    for (ks, _, ee) in spans {
        out.extend_from_slice(&body[at(ks)..at(ee)]);
    }
    Ok(())
}

// --- Floating point -------------------------------------------------------

/// Decode IEEE 754 binary16 bits.
fn f16_bits_to_f64(h: u16) -> f64 {
    let sign = if h & 0x8000 != 0 { -1.0 } else { 1.0 };
    let exp = i32::from((h >> 10) & 0x1f);
    let mant = f64::from(h & 0x3ff);
    match exp {
        0 => sign * mant * f64::powi(2.0, -24),
        31 if mant == 0.0 => sign * f64::INFINITY,
        31 => f64::NAN,
        _ => sign * (1.0 + mant / 1024.0) * f64::powi(2.0, exp - 15),
    }
}

/// True if `f` (not NaN) converts to binary32 and back without loss.
#[inline]
fn f64_fits_f32(f: f64) -> bool {
    f64::from(f as f32).to_bits() == f.to_bits()
}

/// binary16 bits for `f` if `f` (not NaN) is exactly representable.
fn f64_to_f16_exact(f: f64) -> Option<u16> {
    if !f64_fits_f32(f) {
        return None;
    }
    f32_to_f16_exact(f as f32)
}

/// binary16 bits for `f` if `f` (not NaN) is exactly representable,
/// including as a binary16 subnormal.
fn f32_to_f16_exact(f: f32) -> Option<u16> {
    let bits = f.to_bits();
    let sign = ((bits >> 16) & 0x8000) as u16;
    let exp = ((bits >> 23) & 0xff) as i32;
    let mant = bits & 0x7f_ffff;
    if exp == 0xff {
        return (mant == 0).then_some(sign | 0x7c00);
    }
    if exp == 0 {
        // Zero, or a binary32 subnormal (far below binary16's range).
        return (mant == 0).then_some(sign);
    }
    let e = exp - 127;
    if (-14..=15).contains(&e) {
        // binary16 normal: the 13 low mantissa bits must be zero.
        if mant & 0x1fff != 0 {
            return None;
        }
        return Some(sign | (((e + 15) as u16) << 10) | (mant >> 13) as u16);
    }
    if (-24..=-15).contains(&e) {
        // binary16 subnormal: value = h * 2^-24, h = significand >> shift.
        let significand = mant | 0x80_0000;
        let shift = (-(e + 1)) as u32;
        if significand & ((1 << shift) - 1) != 0 {
            return None;
        }
        return Some(sign | (significand >> shift) as u16);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn int(i: i64) -> Value {
        Value::Integer(i.into())
    }

    fn roundtrip(h: &str) -> Value {
        let bytes = hex(h);
        let v = from_slice(&bytes).unwrap_or_else(|e| panic!("{h}: {e}"));
        assert_eq!(to_vec(&v).unwrap(), bytes, "re-encode of {h}");
        validate(&bytes, DEFAULT_MAX_DEPTH).unwrap();
        v
    }

    fn rejects(h: &str) -> String {
        let bytes = hex(h);
        assert!(
            validate(&bytes, DEFAULT_MAX_DEPTH).is_err(),
            "skip accepted {h}"
        );
        match from_slice(&bytes) {
            Err(CatError::InvalidCbor(m)) => m,
            other => panic!("{h} should be rejected, got {other:?}"),
        }
    }

    // RFC 8949 Appendix A vectors that are in deterministic form.
    #[test]
    fn rfc8949_appendix_a_deterministic_vectors() {
        let cases: &[(&str, Value)] = &[
            ("00", int(0)),
            ("01", int(1)),
            ("0a", int(10)),
            ("17", int(23)),
            ("1818", int(24)),
            ("1819", int(25)),
            ("1864", int(100)),
            ("1903e8", int(1000)),
            ("1a000f4240", int(1_000_000)),
            ("1b000000e8d4a51000", int(1_000_000_000_000)),
            ("1bffffffffffffffff", Value::Integer(Integer::MAX)),
            ("3bffffffffffffffff", Value::Integer(Integer::MIN)),
            ("20", int(-1)),
            ("29", int(-10)),
            ("3863", int(-100)),
            ("3903e7", int(-1000)),
            ("f90000", Value::Float(0.0)),
            ("f98000", Value::Float(-0.0)),
            ("f93c00", Value::Float(1.0)),
            ("fb3ff199999999999a", Value::Float(1.1)),
            ("f93e00", Value::Float(1.5)),
            ("f97bff", Value::Float(65504.0)),
            ("fa47c35000", Value::Float(100000.0)),
            ("fa7f7fffff", Value::Float(f64::from(f32::MAX))),
            ("fb7e37e43c8800759c", Value::Float(1.0e300)),
            ("f90001", Value::Float(5.960464477539063e-8)),
            ("f90400", Value::Float(0.00006103515625)),
            ("f9c400", Value::Float(-4.0)),
            ("fbc010666666666666", Value::Float(-4.1)),
            ("f97c00", Value::Float(f64::INFINITY)),
            ("f9fc00", Value::Float(f64::NEG_INFINITY)),
            ("f4", Value::Bool(false)),
            ("f5", Value::Bool(true)),
            ("f6", Value::Null),
            ("40", Value::Bytes(vec![])),
            ("4401020304", Value::Bytes(vec![1, 2, 3, 4])),
            ("60", Value::Text(String::new())),
            ("6161", Value::Text("a".into())),
            ("6449455446", Value::Text("IETF".into())),
            ("62225c", Value::Text("\"\\".into())),
            ("62c3bc", Value::Text("\u{fc}".into())),
            ("63e6b0b4", Value::Text("\u{6c34}".into())),
            ("64f0908591", Value::Text("\u{10151}".into())),
            ("80", Value::Array(vec![])),
            ("83010203", Value::Array(vec![int(1), int(2), int(3)])),
            (
                "8301820203820405",
                Value::Array(vec![
                    int(1),
                    Value::Array(vec![int(2), int(3)]),
                    Value::Array(vec![int(4), int(5)]),
                ]),
            ),
            ("a0", Value::Map(vec![])),
            (
                "a201020304",
                Value::Map(vec![(int(1), int(2)), (int(3), int(4))]),
            ),
            (
                "a26161016162820203",
                Value::Map(vec![
                    (Value::Text("a".into()), int(1)),
                    (Value::Text("b".into()), Value::Array(vec![int(2), int(3)])),
                ]),
            ),
            (
                "c074323031332d30332d32315432303a30343a30305a",
                Value::Tag(0, Box::new(Value::Text("2013-03-21T20:04:00Z".into()))),
            ),
            ("c11a514b67b0", Value::Tag(1, Box::new(int(1363896240)))),
            (
                "d82076687474703a2f2f7777772e6578616d706c652e636f6d",
                Value::Tag(32, Box::new(Value::Text("http://www.example.com".into()))),
            ),
        ];
        for (h, expected) in cases {
            assert_eq!(&roundtrip(h), expected, "{h}");
            assert_eq!(to_vec(expected).unwrap(), hex(h), "encode {h}");
        }
    }

    #[test]
    fn rejects_non_shortest_arguments() {
        for h in [
            "1800",
            "1817",
            "190000",
            "1900ff",
            "1a00000000",
            "1a0000ffff",
            "1b0000000000000000",
            "1b00000000ffffffff",
            "3817",
            "390000",
            "5801aa",
            "590001aa",
            "780161",
            "9800",
            "b800",
            "d800f6",
            "d9000001",
            "a11801f6",
        ] {
            let m = rejects(h);
            assert!(m.contains("shortest"), "{h}: {m}");
        }
    }

    #[test]
    fn rejects_non_shortest_floats() {
        for h in [
            "fa00000000",         // 0.0 as single
            "fa3f800000",         // 1.0 as single
            "fb3ff0000000000000", // 1.0 as double
            "fb3fe0000000000000", // 0.5 as double
            "fb47efffffe0000000", // f32::MAX as double
            "fa7f800000",         // +inf as single
            "fb7ff0000000000000", // +inf as double
            "fa33800000",         // smallest binary16 subnormal as single
            "fb8000000000000000", // -0.0 as double
        ] {
            let m = rejects(h);
            assert!(m.contains("float not in shortest form"), "{h}: {m}");
        }
    }

    #[test]
    fn rejects_nan_in_every_width() {
        for h in ["f97e00", "f97e01", "fa7fc00000", "fb7ff8000000000000"] {
            assert!(rejects(h).contains("NaN"), "{h}");
        }
    }

    #[test]
    fn rejects_indefinite_lengths_and_break() {
        for h in [
            "5f41aaff",
            "7f6161ff",
            "9f01ff",
            "bf0101ff",
            "ff",
            "83019f02ff03",
        ] {
            rejects(h);
        }
    }

    #[test]
    fn rejects_reserved_and_unsupported_simple_values() {
        for h in [
            "1c", "3d", "5e", "f7", "f0", "f3", "f820", "f8ff", "fc", "fd", "fe",
        ] {
            rejects(h);
        }
    }

    #[test]
    fn rejects_unsorted_and_duplicate_keys() {
        assert!(rejects("a202000100").contains("deterministic order"));
        assert!(rejects("a201000100").contains("Duplicate"));
        // Bytewise order: 23 (0x17) < 24 (0x1818) < -1 (0x20).
        roundtrip("a317001818002000");
        assert!(rejects("a220001700").contains("deterministic"));
        // Integer keys before byte strings before text strings.
        roundtrip("a30100416100616100");
        assert!(rejects("a2616100410000").contains("deterministic"));
        // Shorter strings sort first (their length lives in the head).
        roundtrip("a261610062616100");
        // Nested maps are checked too.
        assert!(rejects("a101a202000100").contains("deterministic"));
    }

    #[test]
    fn rejects_non_label_map_keys() {
        for h in [
            "a1f400",
            "a1f600",
            "a1f93c0000",
            "a1800000",
            "a1a00000",
            "a1c10000",
        ] {
            assert!(rejects(h).contains("map keys must be"), "{h}");
        }
    }

    #[test]
    fn rejects_invalid_utf8() {
        for h in ["61ff", "62c328", "63eda080", "64f4908080"] {
            assert!(rejects(h).contains("UTF-8"), "{h}");
        }
    }

    #[test]
    fn rejects_truncation_and_trailing_bytes() {
        for h in [
            "", "18", "19ff", "1aff", "1bff", "4201", "6261", "8201", "a101", "c1", "f9", "fa0000",
        ] {
            rejects(h);
        }
        assert!(rejects("0000").contains("trailing"));
        assert!(rejects("a0f6").contains("trailing"));
    }

    #[test]
    fn hostile_lengths_fail_before_allocating() {
        // Claimed lengths far beyond the buffer must fail on the length
        // check, not on an allocation.
        for h in [
            "5bffffffffffffffff",
            "7bffffffffffffffff",
            "9bffffffffffffffff",
            "bbffffffffffffffff",
            "9b7fffffffffffffff",
            "bb4000000000000000",
            "9a0001000000",
        ] {
            rejects(h);
        }
        // A map needs at least two bytes per entry.
        rejects("a20102");
    }

    #[test]
    fn depth_limit() {
        let nest = |n: usize| {
            let mut b = vec![0x81; n];
            b.push(0x00);
            b
        };
        assert!(from_slice(&nest(DEFAULT_MAX_DEPTH)).is_ok());
        assert!(from_slice(&nest(DEFAULT_MAX_DEPTH + 1)).is_err());
        assert!(from_slice_with_max_depth(&nest(3), 3).is_ok());
        assert!(from_slice_with_max_depth(&nest(4), 3).is_err());
        assert!(validate(&nest(4), 3).is_err());
        // Tags count as a level.
        assert!(from_slice_with_max_depth(&hex("c1c1c100"), 2).is_err());
        assert!(from_slice_with_max_depth(&hex("c1c100"), 2).is_ok());
        // A very deep input fails cleanly rather than overflowing the stack.
        assert!(from_slice(&nest(1_000_000)).is_err());
    }

    #[test]
    fn encoder_sorts_maps_and_rejects_duplicates() {
        let v = Value::Map(vec![
            (Value::Text("b".into()), int(1)),
            (int(-1), int(2)),
            (int(24), int(3)),
            (int(0), int(4)),
            (Value::Bytes(vec![0]), int(5)),
        ]);
        let enc = to_vec(&v).unwrap();
        assert_eq!(enc, hex("a500041818032002410005616201"));
        from_slice(&enc).unwrap();
        // In-order encoding keeps the caller's order.
        assert_eq!(to_vec_in_order(&v).unwrap()[1], 0x61);

        let dup = Value::Map(vec![(int(5), int(1)), (int(1), int(2)), (int(5), int(3))]);
        assert!(to_vec(&dup).is_err());
        let dup_sorted = Value::Map(vec![(int(1), int(1)), (int(1), int(2))]);
        assert!(to_vec(&dup_sorted).is_err());
        assert!(to_vec_in_order(&dup).is_ok());

        let bad_key = Value::Map(vec![(Value::Null, int(1))]);
        assert!(to_vec(&bad_key).is_err());
        assert!(to_vec(&Value::Float(f64::NAN)).is_err());
        assert_eq!(
            to_vec_in_order(&Value::Float(f64::NAN)).unwrap(),
            hex("f97e00")
        );
    }

    #[test]
    fn encoder_depth_cap() {
        let mut v = int(0);
        for _ in 0..(MAX_ENCODE_DEPTH + 1) {
            v = Value::Array(vec![v]);
        }
        assert!(to_vec(&v).is_err());
    }

    #[test]
    fn integer_conversions() {
        assert_eq!(i64::try_from(Integer::from(-5i32)).unwrap(), -5);
        assert!(u64::try_from(Integer::from(-1i8)).is_err());
        assert!(Integer::try_from(i128::from(u64::MAX) + 1).is_err());
        assert!(Integer::try_from(-(1i128 << 64) - 1).is_err());
        assert_eq!(
            i128::from(Integer::try_from(-(1i128 << 64)).unwrap()),
            -(1i128 << 64)
        );
        assert!(Integer::try_from(u128::from(u64::MAX) + 1).is_err());
    }

    /// Every binary16 bit pattern either is NaN (rejected) or decodes and
    /// re-encodes to the identical three bytes.
    #[test]
    fn exhaustive_half_precision() {
        for h in 0..=u16::MAX {
            let mut bytes = vec![0xf9];
            bytes.extend_from_slice(&h.to_be_bytes());
            let is_nan = (h & 0x7c00) == 0x7c00 && (h & 0x3ff) != 0;
            match from_slice(&bytes) {
                Ok(v) => {
                    assert!(!is_nan);
                    assert_eq!(to_vec(&v).unwrap(), bytes, "half {h:#06x}");
                }
                Err(_) => assert!(is_nan, "half {h:#06x} rejected"),
            }
        }
    }

    /// Single precision values decode iff they are not exactly binary16,
    /// and every accepted one round-trips. Strided over all 2^32 patterns.
    #[test]
    fn single_precision_round_trip() {
        let mut bits: u32 = 0;
        loop {
            let f = f32::from_bits(bits);
            let mut bytes = vec![0xfa];
            bytes.extend_from_slice(&bits.to_be_bytes());
            let res = from_slice(&bytes);
            if f.is_nan() || f32_to_f16_exact(f).is_some() {
                assert!(res.is_err(), "single {bits:#010x}");
            } else {
                assert_eq!(to_vec(&res.unwrap()).unwrap(), bytes, "single {bits:#010x}");
            }
            match bits.checked_add(65_521) {
                Some(b) => bits = b,
                None => break,
            }
        }
    }

    /// Exhaustive cross-check of the binary16 exactness test against the
    /// decoder: every half value, converted to f32 / f64, must be reported
    /// as exactly representable with the same bits.
    #[test]
    fn f16_exactness_agrees_with_decoding() {
        for h in 0..=u16::MAX {
            let f = f16_bits_to_f64(h);
            if f.is_nan() {
                continue;
            }
            assert_eq!(f64_to_f16_exact(f), Some(h), "{h:#06x}");
            assert_eq!(f32_to_f16_exact(f as f32), Some(h), "{h:#06x}");
            // Halfway to the next representable half is never exact.
            if f.is_finite() && f != 0.0 {
                let nudged = f64::from_bits(f.to_bits() + 1);
                assert_eq!(f64_to_f16_exact(nudged), None, "{h:#06x}+ulp");
            }
        }
    }

    /// All inputs of up to three bytes: whatever decodes must re-encode to
    /// the same bytes, and the skip path must agree with the decode path.
    #[test]
    fn exhaustive_short_inputs_round_trip() {
        let mut buf = [0u8; 3];
        for len in 1..=3usize {
            let total: u32 = 1 << (8 * len);
            for n in 0..total {
                for (i, b) in buf.iter_mut().enumerate().take(len) {
                    *b = (n >> (8 * i)) as u8;
                }
                let input = &buf[..len];
                let decoded = from_slice(input);
                assert_eq!(
                    decoded.is_ok(),
                    validate(input, DEFAULT_MAX_DEPTH).is_ok(),
                    "skip/decode disagree on {input:02x?}"
                );
                if let Ok(v) = decoded {
                    assert_eq!(to_vec(&v).unwrap(), input, "{input:02x?}");
                }
            }
        }
    }

    #[test]
    fn zero_copy_reader() {
        // 18([h'a10126', {}, h'01', h'02'])
        let b = hex("d28443a10126a041014102");
        let mut d = Decoder::new(&b);
        assert_eq!(d.tag().unwrap(), 18);
        assert_eq!(d.array_len().unwrap(), 4);
        assert_eq!(d.bytes().unwrap(), hex("a10126").as_slice());
        assert_eq!(d.peek_major(), Some(MAJOR_MAP));
        d.skip(2, DEFAULT_MAX_DEPTH).unwrap();
        assert_eq!(d.bytes().unwrap(), &[1]);
        assert_eq!(d.bytes().unwrap(), &[2]);
        d.finish().unwrap();

        let mut d = Decoder::new(&b);
        assert_eq!(d.array_len(), Err(CborError::TypeMismatch));
        let mut d = Decoder::new(&[0x62, 0xff, 0xfe]);
        assert_eq!(d.text(), Err(CborError::InvalidUtf8));
    }

    #[test]
    fn head_len_matches_write_head() {
        for arg in [
            0u64,
            23,
            24,
            255,
            256,
            65535,
            65536,
            u32::MAX as u64,
            u32::MAX as u64 + 1,
            u64::MAX,
        ] {
            let mut out = Vec::new();
            write_head(&mut out, MAJOR_BYTES, arg);
            assert_eq!(out.len(), head_len(arg), "{arg}");
        }
    }
}
