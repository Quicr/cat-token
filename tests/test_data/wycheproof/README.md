# Wycheproof ML-DSA vectors

Verbatim copies of [C2SP/wycheproof](https://github.com/C2SP/wycheproof)
`testvectors_v1/` at commit `c0cfeee0654850a5f407628a00381e6e685227cd`,
licensed Apache-2.0. Used by `tests/test_crypto_wycheproof.rs` (`pqc`
feature). Excluded from the published crate.

| File | Tests | git blob SHA-1 |
|---|---:|---|
| `mldsa_65_verify_test.json` | 210 | `fa871a3c8c76b0cf871879243ad34fa2cbd79000` |
| `mldsa_87_verify_test.json` | 241 | `a36d36421cf441440624446d2b8419646609b077` |
| `mldsa_65_sign_seed_test.json` | 105 | `ff302e20c0b847e66fdcc7444cd63fc1cd7bf634` |
| `mldsa_87_sign_seed_test.json` | 96 | `12de61b7700ba4ede53647e14abeb57fdb1d3101` |

Check a copy against upstream with `git hash-object <file>`, which must
equal the blob SHA from
`gh api "repos/C2SP/wycheproof/contents/testvectors_v1/<file>?ref=<commit>" --jq .sha`.

To update, download the four files from a newer commit, compare the
blob SHAs, then update this table and the commit in the test header.
