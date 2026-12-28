# Changelog

## Unreleased

### Summary

`ciborium` is replaced by an in-crate strict CBOR codec, `cat_token::cbor`.
The decoder accepts only RFC 8949 §4.2.1 deterministic encodings, so a
token this crate accepts has exactly one valid byte representation.
Previously the decoder normalised non-canonical input. That let the issuer,
and anyone on the path, produce byte-distinct copies of a valid token: the
COSE envelope (tag, array, unprotected header, length prefixes) is not
covered by the signature. Downstream code may now treat the bytes of an
accepted token as its identity, for example as a cache or dedup key.

### Breaking: public API

| Before | After |
| --- | --- |
| `CatToken::custom_claims() -> &HashMap<i64, ciborium::Value>` | `-> &HashMap<i64, cat_token::cbor::Value>` |
| `CatToken::custom_claim(key) -> Option<&ciborium::Value>` | `-> Option<&cat_token::cbor::Value>` |
| `CatToken::set_custom_claim(key, value: ciborium::Value)` | `value: cat_token::cbor::Value` |
| `ciborium` was a public dependency through the three items above | removed from `[dependencies]` (it remains a dev-dependency, used only as a reference decoder in tests) |

`cbor::Value` has the same variants as `ciborium::Value` (`Integer`,
`Bytes`, `Float`, `Text`, `Bool`, `Null`, `Tag`, `Array`, `Map`), so most
code changes only its import path. Differences:

- `cbor::Value` is `#[non_exhaustive]`. A `match` outside this crate needs
  a wildcard arm.
- `cbor::Integer` covers the CBOR range `-2^64 ..= 2^64-1`. `From` is
  implemented for every primitive integer up to 64 bits; `TryFrom` goes to
  every primitive integer, and from `i128` / `u128`. `Value::Integer(5.into())`
  and `i64::try_from(int)` work as before.
- There is no `Undefined` variant; `undefined` is rejected on input.
- `Serialize` (for example to JSON) writes integers as numbers, byte
  strings as serde bytes, and a tag as `{"tag": n, "value": v}`.

New public items in `cat_token::cbor`:

- `from_slice(&[u8]) -> Result<Value, CatError>`: strict decode of
  exactly one item, nesting at most `DEFAULT_MAX_DEPTH` (32).
- `from_slice_with_max_depth(&[u8], usize)`
- `to_vec(&Value) -> Result<Vec<u8>, CatError>`: deterministic encoding.
  Map entries are sorted by encoded key. Fails on duplicate keys, on map
  keys other than integer / byte string / text string, on NaN, and on
  nesting deeper than 256.
- `to_vec_in_order(&Value)`: same heads, but map entries keep the given
  order (duplicates allowed) and NaN is written as `0xf97e00`. Use it to
  build interop and negative test vectors.
- `Value`, `Integer`, `IntegerOutOfRange`, `DEFAULT_MAX_DEPTH`

### Breaking: wire behaviour (decoder)

The following inputs were accepted before and are now rejected with
`CatError::InvalidCbor`. This applies everywhere CBOR is read: the COSE_Sign1 /
COSE_Mac0 envelope, protected and unprotected headers, CWT payloads,
composite claim sets, DPoP CWT proofs, and COSE_Encrypt0.

- Integers, lengths or tag numbers not in shortest form (e.g. `0x1801` for 1).
- Indefinite-length byte strings, text strings, arrays or maps.
- Floats not in their shortest exact width (e.g. 0.5 as a double instead
  of `0xf93800`). NaN in any width.
- Map keys out of bytewise order of their encodings, at any depth. Before,
  only integer keys were checked; text and byte-string keys were not.
- Map keys that are not integers, byte strings or text strings.
- The simple value `undefined`. Before, it was silently decoded as `null`.
- A non-canonical COSE envelope even when the signed parts are intact: for
  example a re-encoded tag, an indefinite outer array, a wider length
  prefix on the signature, or an unsorted or duplicate-label unprotected
  header.

`cwt::peek_issuer` (run before signature verification on the
`Decoder::with_resolver` path) now validates the whole payload. Before, it
walked only up to 128 top-level entries.

The CBOR-layer error messages changed. Code that matches on
`CatError::InvalidCbor(msg)` text should match on the variant instead.

Issuer interoperability: the tokens in `tokenator-test-tokens.md`, produced
by an independent encoder, decode identically before and after this change.
SD-CWT payloads that use `simple(59)` as a map key are rejected, because
only integer, byte-string and text-string keys are allowed. SD-CWT is
outside this crate's profile.

### Encoder output

`encode_token`, `Cwt::encode_payload`, DPoP and COSE_Encrypt0 output is
byte-identical to before. ciborium already wrote shortest-form heads and
floats, and claim maps were already sorted. The fixed vectors in
`tests/test_data/` still match. The one behaviour change: `to_vec` now
sorts *every* map, including caller-built custom-claim values, and refuses
duplicate keys and NaN instead of emitting a token the decoder would
reject.

### Performance

The envelope and headers are read without copying them, and the
signing-input / `Sig_structure` buffers are written directly at their exact
size. Composite claims are no longer re-encoded and re-decoded.
Measurements on Apple Silicon, release build:

| Operation | Before | After |
| --- | --- | --- |
| `Cwt::decode_payload`, simple / medium / complex | 798 ns / 1.32 µs / 3.03 µs | 297 ns / 446 ns / 1.04 µs |
| `Cwt::encode_payload`, simple / complex | 340 ns / 1.24 µs | 262 ns / 1.03 µs |
| `Decoder::decode`, HS256, 101-byte token | 1.97 µs | 0.96 µs |
| `encode_token`, HS256 | 1.39 µs | 1.08 µs |

ES256 / PS256 decode is unchanged: signature verification dominates it.

### Testing

- `src/cbor.rs` unit tests: the RFC 8949 Appendix A vectors in
  deterministic form; rejection of each non-canonical form; every binary16
  bit pattern; a stride over binary32; every input of up to three bytes,
  checking that decode and validate-only agree and that accepted input
  re-encodes to itself.
- `tests/test_strict_cbor.rs`: payload and envelope malleability
  regressions, the fixed-point property for encoded tokens, custom claim
  canonicalisation, and `peek_issuer` strictness.
- `tests/test_cbor_differential.rs`: differential test against `ciborium`
  on random values and byte-level mutations (`CBOR_DIFF_ITERS` sets the
  iteration count).
- `fuzz/fuzz_targets/fuzz_cbor_strict.rs`: new libFuzzer target for the
  same invariants. `fuzz_decode_token` was repaired: it called a removed
  function. It now runs both the algorithm and the resolver decoder paths.
