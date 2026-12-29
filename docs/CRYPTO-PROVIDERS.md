# Crypto providers

cat-token runs every cryptographic primitive (hashing, HMAC, ES256,
PS256, AES-GCM and the CSPRNG) through a **`CryptoProvider`**. The
crate keeps protocol logic, encoding and security policy. The provider
supplies the primitives. Supporting a new crypto library means
implementing one trait and two key-handle traits. Nothing else in the
crate changes.

With the `pqc` feature, both shipped providers also implement
**ML-DSA-65 and ML-DSA-87** (FIPS 204) post-quantum token signatures.
See [§9](#9-post-quantum-signatures-ml-dsa), and [PQC.md](PQC.md) for
IETF/NSA guidance and scope.

| Provider | Feature | Library | Status |
|---|---|---|---|
| `RustCryptoProvider` | always compiled | `p256`, `rsa`, `sha2`, `hmac`, `aes-gcm`, `getrandom` | default |
| `BoringSslProvider` | `boringssl` | BoringSSL via [`cloudflare/boring`](https://github.com/cloudflare/boring) 5.6 | default when the feature is on |
| `BoringSslProvider` in FIPS mode | `fips` | the same, built as BoringSSL's FIPS module | the only provider allowed ([§10](#10-fips-mode)) |
| mbedTLS, CiscoSSL, HSM/PKCS#11, … | — | — | see [Writing a provider](#7-writing-a-provider) |

---

## 1. Architecture

```
            ┌─────────────────────────── cat-token ────────────────────────────┐
 token  ──▶ │ COSE/CWT decode ─▶ Es256Algorithm / Ps256Algorithm / Hmac…       │
 bytes      │                    │  policy: sig length, RSA 2048–4096,         │
            │                    │  key↔alg binding, PEM labels, constant-time │
            │                    │  MAC compare, mismatched-pair rejection     │
            │                    ▼                                             │
            │        Box<dyn SigningKeyHandle> / Box<dyn VerifyingKeyHandle>   │
            │                    │   (parsed once, at key construction)        │
            │  claims, trie, ────┤                                             │
            │  catpor, JWK,      ▼                                             │
            │  Encrypt0 ──▶ &'static dyn CryptoProvider                        │
            └────────────────────┬─────────────────────────────────────────────┘
                                 │  sha256 · sha512_256 · hmac_sha256 · fill_random
                                 │  generate / import keys · aead_seal / aead_open
                 ┌───────────────┼────────────────┬──────────────────┐
                 ▼               ▼                ▼                  ▼
            RustCrypto       BoringSSL        mbedTLS (future)  CiscoSSL (future)
```

The source is under `src/crypto/`:

| File | Contents |
|---|---|
| `provider.rs` | The `CryptoProvider`, `SigningKeyHandle` and `VerifyingKeyHandle` traits, `SignatureAlgorithm`, `AeadAlgorithm`, and default-provider selection |
| `rustcrypto.rs` | `RustCryptoProvider` and its `RUST_CRYPTO` static |
| `boringssl.rs` | `BoringSslProvider` and its `BORINGSSL` static (`boringssl` feature only) |
| `conformance.rs` | The public conformance suite every provider must pass |
| `mldsa.rs` | `MlDsa65Algorithm` / `MlDsa87Algorithm` (policy layer) and the canonical RFC 9881 key encoders/parsers (`pqc` feature only) |
| `mod.rs` | `Es256Algorithm`, `Ps256Algorithm` and `HmacSha256Algorithm` (the policy layer), plus COSE helpers |

### Policy vs. mechanism

The crate enforces these checks for every provider, so a new backend
cannot weaken them:

| Check | Where |
|---|---|
| ES256 signature is exactly 64 bytes (`r ‖ s`), else `SignatureVerificationFailed` | `Es256Algorithm::verify` |
| PS256 signature length equals the modulus length | `Ps256Algorithm::verify` |
| ML-DSA signatures and public keys are exactly the parameter set's length (3309/1952 B for 65, 4627/2592 B for 87); only the canonical SPKI is handed to a provider | `MlDsa65Algorithm`, `MlDsa87Algorithm` |
| RSA modulus is 2048–4096 bits (`MIN_RSA_KEY_SIZE..=MAX_RSA_KEY_SIZE`), for verify *and* signing keys | `Ps256Algorithm::from_*` |
| HMAC tag is exactly 32 bytes and compared in constant time; the expected tag is zeroized | `HmacSha256Algorithm::verify` |
| Provider-returned key handles carry the requested algorithm | `require_algorithm` |
| ES256 public keys are parsed a second time by `p256` as a cross-check | `Es256Algorithm::from_public_key_der_with_provider` |
| `from_key_pair` rejects a verifying key that isn't the public half of the signing key | `Es256Algorithm::from_key_pair` |
| PEM loaders accept only `PRIVATE KEY` or `PUBLIC KEY` labels, as appropriate; private PEM is decoded into zeroizing storage | `decode_*_pem` |
| A provider that emits a wrong-length signature is reported as an error, never put on the wire | `*::sign` |
| AEAD key and nonce lengths are checked before the backend is called | `check_aead_lengths` |
| COSE `Sig_structure` / `MAC_structure` / `Enc_structure` construction | crate |

The provider is responsible for correct primitives, full key
validation on import, wiping private keys on drop, and thread safety.

---

## 2. Choosing a provider

### Build-time default

```toml
# RustCrypto (pure Rust, no C toolchain needed)
cat-token = "0.3"

# BoringSSL: every primitive runs in BoringSSL
cat-token = { version = "0.3", features = ["boringssl"] }
```

With `boringssl` enabled, `default_provider()` resolves to BoringSSL.
The RustCrypto provider stays compiled, so it can be selected
explicitly (the test-vector generator does this; see §4).

> Cargo features are additive. If any crate in your dependency graph
> enables `cat-token/boringssl`, the default switches to BoringSSL for
> the whole process. To pin a backend regardless of features, call
> `install_default` (below).

### Runtime override: `install_default`

```rust
use cat_token::crypto;

fn main() {
    // Must be the first cryptographic operation in the process.
    crypto::install_default(&crypto::RUST_CRYPTO).expect("provider already fixed");
    // ...
}
```

The default resolves **once**, on first use, in this order:

1. what `install_default` set before that first use;
2. BoringSSL if the `boringssl` feature is enabled;
3. RustCrypto.

After that it is frozen. A later `install_default` returns an error
naming the provider in use, so the backend can't change underneath live
keys. Check `crypto::default_provider().name()` at startup if you need
to assert which backend you got.

### Per-key binding

Each key remembers the provider it was created with:

```rust
use cat_token::crypto::RUST_CRYPTO;
use cat_token::*;

let issuer = Es256Algorithm::generate_with_provider(&RUST_CRYPTO)?;
let relay  = Es256Algorithm::from_public_key_der_with_provider(&spki_der, &RUST_CRYPTO)?;
let hmac   = HmacSha256Algorithm::new_with_provider(&key, &RUST_CRYPTO);
assert_eq!(issuer.provider_name(), "rustcrypto");
```

| Type | Default-provider constructors | Explicit-provider constructors |
|---|---|---|
| `Es256Algorithm` | `new_with_key_pair`, `from_key_pair`, `new_verifier`, `from_{public,private}_key_{pem,der}` | `generate_with_provider`, `from_{public,private}_key_der_with_provider` |
| `Ps256Algorithm` | `new_with_key_pair`, `new_verifier`, `from_{public,private}_key_{pem,der}` | `generate_with_provider`, `from_{public,private}_key_der_with_provider` |
| `HmacSha256Algorithm` | `new`, `from_secret_key`, `generate_key` | `new_with_provider` |

Primitives with no key object always use the **default** provider:
claim hashing (`catu`/`cath` SHA-256 and SHA-512/256), URI-trie hash
matching, JWK thumbprints, `catpor` randomness, DPoP embedded-key
verification and COSE_Encrypt0.

---

## 3. Building with BoringSSL

`boring-sys` compiles the vendored BoringSSL sources and generates
bindings with `bindgen`, so the build machine needs:

- `cmake`
- a C/C++ compiler (Xcode CLT, GCC or Clang)
- `libclang` for bindgen

Verified on macOS arm64 with Homebrew `cmake` and Xcode clang.

**`LIBCLANG_PATH` pitfall.** If `LIBCLANG_PATH` points at a cross
toolchain's libclang (for example an ESP32/xtensa toolchain), bindgen
fails with `unknown type name '__uint32_t'` followed by an
`arm64-apple-darwin` assertion. Override it for the build:

```sh
LIBCLANG_PATH=/Applications/Xcode.app/Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr/lib \
  cargo test --features boringssl
```

Other `boring-sys` build knobs (prebuilt BoringSSL via
`BORING_BSSL_PATH`, sysroots, cross-compilation) are documented in the
[`boring` repository](https://github.com/cloudflare/boring).

**On `cloudflare/boring`.** As of 2026-12-02 the repository is under
active maintenance by Cloudflare, which also runs it in production
(Pingora, quiche). It has 100+ contributors, releases every 1–3 weeks
(v5.3 → v5.6.1 between October and November 2026), recent commits that
harden FFI slice handling and fix leaks on error paths, and it is not
archived. Licences are Apache-2.0 for `boring` and MIT for `boring-sys`
(BoringSSL itself is ISC/OpenSSL), all allowed by `deny.toml`.

---

## 4. Behavioural differences between providers

Both providers produce output that verifies under the other; the
interop suite checks every direction. The one observable difference is
the ES256 nonce:

| | RustCrypto | BoringSSL |
|---|---|---|
| ES256 nonce | RFC 6979, deterministic: same key and message give the same signature | Hedged: the nonce is derived from the private key and digest mixed with fresh entropy, so signatures differ each time. A stuck RNG can't repeat `k`. |

Because BoringSSL ES256 signatures aren't reproducible, anything that
must be **byte-reproducible** pins RustCrypto explicitly:
`generate-test-vectors` and `tests/test_vectors.rs`
(`es256_algorithm_deterministic`). The vector generator produces
identical output, with 30/30 draft vectors matching, with and without
`--features boringssl`.

PS256 is randomised (PSS salt) on both.

ML-DSA mirrors ES256: RustCrypto uses the FIPS 204 deterministic
variant, and BoringSSL signs hedged (`rnd` drawn fresh per signature).
Both verify the other's output, and `tests/test_crypto_pqc.rs` pins the
RustCrypto signature bytes.

---

## 5. Security notes

- **Marvin (RUSTSEC-2023-0071).** The `rsa` crate's private-key
  operations are not constant time. Issuers that sign PS256 can avoid
  that code path entirely by building with `boringssl`: PS256 signing
  then runs in BoringSSL's constant-time RSA. See
  `docs/DEPENDENCY-DEBT.md`.
- **RUSTSEC-2026-0387 (`crypto-bigint` 0.5 constant-time issues).**
  `p256 0.13` depends on `crypto-bigint 0.5.5`, and the fix exists only
  in 0.7.6+. This affects secret-scalar arithmetic in RustCrypto ES256
  *signing*. Verification works on public values only. Issuers that
  sign ES256 can avoid the affected code by building with `boringssl`.
  The advisory predates the provider work and is not suppressed in
  `deny.toml`.
- **What still uses RustCrypto under `boringssl`.** Only *public* key
  parsing and encoding (`p256::VerifyingKey`, `rsa::RsaPublicKey`) for
  the public API types `Es256Algorithm::verifying_key()`,
  `Ps256Algorithm::public_key()` and `Jwk` conversions, and the RSA
  modulus-size policy check. None of these touch secret material.
  `Es256Algorithm::from_key_pair` takes a `p256::SigningKey`, whose
  public key `p256` derived when you built it. To keep all private-key
  math inside BoringSSL, load signing keys with
  `from_private_key_{pem,der}` instead (the `cat-cli` binary does).
- **`generate_jti`** (DPoP proof IDs) formats 16 bytes from the default
  provider's `fill_random` as a v4 UUID. A JTI is a uniqueness nonce, not
  key material, and the function's signature is infallible, so it panics
  if the RNG fails.
- **Strict DER.** OpenSSL-lineage `d2i_*` parsers ignore trailing
  bytes. The BoringSSL provider rejects anything that isn't a single
  DER `SEQUENCE` (`crypto::is_single_der_sequence`) before parsing, so
  it is as strict as the RustCrypto DER decoder. Use the same helper in
  any OpenSSL-derived provider (CiscoSSL).
- **Zeroization.** RustCrypto key types implement `ZeroizeOnDrop`.
  BoringSSL's `OPENSSL_free` cleanses memory, so dropping a key handle
  wipes the key. The BoringSSL AEAD path also wipes its output buffer
  when authentication fails. Known gap, present before this change: the
  RustCrypto `hmac` and `aes-gcm` cipher states are stack values that
  aren't explicitly zeroized.
- **FIPS.** The `fips` feature builds BoringSSL in FIPS mode and refuses
  every other provider. See [§10](#10-fips-mode).

---

## 6. Performance

A provider is a `&'static dyn CryptoProvider`. The cost model:

- **Key parsing happens once.** Constructors import keys into
  provider-native handles (`EVP_PKEY`, `EC_KEY`, `p256::VerifyingKey`).
  Sign and verify never re-parse.
- **No reference counting or locks on the hot path.** Resolving the
  default is one `OnceLock` acquire-load. Handles are owned `Box<dyn …>`.
- **Digests return `[u8; 32]`** with no heap allocation. URI-trie hash
  matching dropped a `Vec` allocation and an `expect`.
- **One virtual call per primitive.** That is a few nanoseconds against
  microseconds for the operation itself.

Measured with `cargo bench --bench crypto_bench` (criterion, macOS
arm64, release build). "Before" is the pre-provider commit `cb7e29f`:

| Operation | Before (`ring` + RustCrypto) | RustCrypto provider | BoringSSL provider |
|---|---:|---:|---:|
| `hash_sha256` (13 B) | 89 ns | 88 ns | 77 ns |
| HMAC-SHA256 sign | 813 ns | 159 ns | 188 ns |
| HMAC-SHA256 verify | 813 ns | 181 ns | 192 ns |
| ES256 sign | 104 µs | 98 µs | 10.6 µs |
| ES256 verify | 168 µs | 167 µs | 26.3 µs |
| PS256 sign (2048) | 717 µs | 705 µs | 307 µs |
| PS256 verify (2048) | 89.6 µs | 87.6 µs | 7.8 µs |
| COSE `Sig_structure` build | 146 ns | 147 ns | 147 ns |
| Claim validation (`token_bench`) | 51.2 ns | 51.4 ns | 51.2 ns |
| MoQT single-scope authorize | 32.3 ns | 32.5 ns | 34.5 ns |

On the RustCrypto provider, every operation matches or beats the
previous implementation. The HMAC speed-up comes from enabling
`sha2`'s ARMv8 SHA-2 backend on aarch64 (`Cargo.toml`, target-specific
`asm` feature; x86_64 already uses SHA-NI). Without that feature,
`sha2` falls back to software rounds and SHA-256 is about 5× slower
than `ring`. Keep it enabled on aarch64. BoringSSL is 4–11× faster on
signatures. Relays verifying ES256 at high rates should prefer it.

---

## 7. Writing a provider

Adding mbedTLS, CiscoSSL, a PKCS#11 HSM or any other backend takes the
same steps.

### 7.1 Skeleton

```rust
use cat_token::crypto::{
    AeadAlgorithm, CryptoProvider, SignatureAlgorithm, SigningKeyHandle, VerifyingKeyHandle,
};
use cat_token::CatError;

pub struct MbedTlsProvider;
pub static MBEDTLS: MbedTlsProvider = MbedTlsProvider;

impl CryptoProvider for MbedTlsProvider {
    fn name(&self) -> &'static str { "mbedtls" }
    fn sha256(&self, data: &[u8]) -> [u8; 32] { /* mbedtls_sha256 */ }
    fn sha512_256(&self, data: &[u8]) -> [u8; 32] { /* see notes */ }
    fn hmac_sha256(&self, key: &[u8], data: &[u8]) -> Result<[u8; 32], CatError> { /* mbedtls_md_hmac */ }
    fn fill_random(&self, buf: &mut [u8]) -> Result<(), CatError> { /* ctr_drbg / psa_generate_random */ }
    fn generate_signing_key(&self, alg: SignatureAlgorithm)
        -> Result<Box<dyn SigningKeyHandle>, CatError> { /* ... */ }
    fn signing_key_from_pkcs8_der(&self, alg: SignatureAlgorithm, der: &[u8])
        -> Result<Box<dyn SigningKeyHandle>, CatError> { /* mbedtls_pk_parse_key */ }
    fn verifying_key_from_spki_der(&self, alg: SignatureAlgorithm, der: &[u8])
        -> Result<Box<dyn VerifyingKeyHandle>, CatError> { /* mbedtls_pk_parse_public_key */ }
    fn aead_seal(&self, alg: AeadAlgorithm, key: &[u8], nonce: &[u8], aad: &[u8], pt: &[u8])
        -> Result<Vec<u8>, CatError> { /* mbedtls_gcm_crypt_and_tag */ }
    fn aead_open(&self, alg: AeadAlgorithm, key: &[u8], nonce: &[u8], aad: &[u8], ct: &[u8])
        -> Result<Vec<u8>, CatError> { /* mbedtls_gcm_auth_decrypt */ }
    // Optional, with defaults: `fips_mode` (false) and
    // `aead_seal_random_nonce` (fill_random + aead_seal). See §10.
}
```

A provider can live in a separate crate. It needs only the public
`cat_token::crypto` items. To ship it inside cat-token, add
`src/crypto/<name>.rs` behind a `<name>` feature, mirroring
`boringssl.rs`, and add it to `builtin_provider()` only if it should
become a default.

### 7.2 Contract checklist

| Requirement | Why it matters |
|---|---|
| `sign` receives the **whole message** (the COSE `Sig_structure`) and hashes it internally with SHA-256 | Signing a pre-hash twice, or not at all, breaks interop |
| ES256 signatures are raw 64-byte `r ‖ s`, zero-padded to 32 bytes each | COSE is not DER. mbedTLS and OpenSSL-family libraries emit DER, so convert (see `boringssl.rs`) |
| PS256 uses PSS + MGF1-SHA-256 + **salt length 32**, set explicitly on both sign and verify | Auto-detected salt lengths accept non-conformant signatures |
| `verify` returns `CatError::SignatureVerificationFailed` for every non-verifying or malformed input; `Ok(true)`/`Ok(false)`-style APIs must map `false` to that error | The suite checks the exact variant |
| Imports reject wrong key type, wrong curve (P-256 only), off-curve points, inconsistent RSA keys and trailing DER bytes | Prevents key confusion; use `is_single_der_sequence` with `d2i`-style parsers |
| Private keys are wiped on drop | Key handles may sit in long-lived resolvers |
| All methods are thread-safe through `&self` (`Send + Sync`) | Relays verify concurrently. mbedTLS needs `MBEDTLS_THREADING_C` or a per-call context, and its CTR-DRBG needs a mutex |
| `fill_random` fails rather than returning weak bytes | `catpor` and nonces fail closed on error |
| `aead_open` releases no plaintext unless the tag verifies | Standard AEAD contract; wipe scratch buffers on failure |
| `aead_seal_random_nonce` returns a fresh `nonce_len()`-byte nonce with `ciphertext ‖ tag` that `aead_open` accepts | COSE_Encrypt0 uses it; a FIPS module should generate the nonce internally (§10) |
| `fips_mode` returns true only if *every* primitive runs in a FIPS module in FIPS mode | The `fips` feature trusts it to admit the provider |
| Digests must not panic | Called on attacker-controlled input |
| With `pqc`: ML-DSA is pure mode with an **empty context**; keys are parsed with the crate's `crypto::mldsa` helpers, not the library's own DER code | RFC 9964 fixes the context; one shared parser means every provider accepts the same bytes |

### 7.3 Library-specific notes

- **CiscoSSL / OpenSSL derivatives.** The `openssl` crate's API is
  almost identical to `boring`'s (`PKey`, `Signer`, `EcdsaSig`), so
  `boringssl.rs` ports nearly line for line. Differences: AEAD uses
  `symm::{encrypt_aead, decrypt_aead}`, since OpenSSL has no `EVP_AEAD`,
  and SHA-512/256 is `EVP_sha512_256()` (OpenSSL ≥ 1.1.1). Keep the `is_single_der_sequence`
  check. In FIPS mode, confirm the module permits PSS with salt
  length 32 and P-256 ECDSA (both are approved).
- **mbedTLS 3.x.** `mbedtls_pk_parse_key` takes a PKCS#8 DER buffer and
  `mbedtls_pk_parse_public_key` takes SPKI DER. `mbedtls_pk_sign` with
  ECDSA emits DER, so convert it to `r ‖ s`. For PS256 call
  `mbedtls_rsa_set_padding(ctx, MBEDTLS_RSA_PKCS_V21, MBEDTLS_MD_SHA256)`
  and use `mbedtls_pk_verify_ext` with
  `mbedtls_pk_rsassa_pss_options { expected_salt_len = 32 }`; the default
  `MBEDTLS_RSA_SALT_LEN_ANY` is too lax. SHA-512/256 is not built in:
  implement it as SHA-512 with the FIPS 180-4 §5.3.6.2 IVs truncated to
  32 bytes, or wrap a vetted implementation. The KAT in the conformance
  suite catches a wrong result.
- **HSM / PKCS#11.** Implement `SigningKeyHandle` over a session object
  handle. `signing_key_from_pkcs8_der` can return an error if keys
  never leave the device; add your own constructor that returns
  `Box<dyn SigningKeyHandle>` and build `Es256Algorithm` from the
  provider's SPKI.

### 7.4 Conformance and interop

Every provider must pass:

```rust
use cat_token::crypto::{conformance, RUST_CRYPTO};

#[test]
fn mbedtls_conforms() {
    conformance::check_provider(&MBEDTLS).unwrap();
    conformance::check_interop(&MBEDTLS, &RUST_CRYPTO).unwrap();
}
```

`check_provider` covers:

- **Known-answer vectors:** SHA-256 and SHA-512/256 (FIPS 180-4),
  HMAC-SHA-256 (RFC 4231 test cases 1 and 6), AES-128/256-GCM (GCM spec
  test cases 4 and 16), and ES256 verify (RFC 6979 A.2.5).
- **Signatures:** generate → sign → verify round trips, SPKI round
  trips, and the exact error variant for tampered, truncated, extended,
  empty, all-zero and out-of-range signatures. It also checks that PSS
  salts are randomised.
- **AEAD:** tamper detection at the start, middle and end of the
  ciphertext and tag; AAD mismatch; short input; key and nonce length
  checks; the empty-message case.
- **Key confusion:** P-384, Ed25519 and RSA keys presented as ES256, EC
  keys presented as PS256, garbage and truncated DER, and trailing
  bytes.
- **ML-DSA-65 and ML-DSA-87 (`pqc`):** the RFC 9881 example seed
  `00 01 .. 1f` must expand to the published LAMPS example public key; sign/verify round
  trips; bit flips in each signature component (`c~`, `z`, hint); wrong
  length, all-zero, empty and wrong-key signatures; ML-DSA keys
  presented as ES256/PS256 and the reverse, keys of one parameter set
  presented as the other; trailing and truncated SPKI
  and PKCS#8.

`check_interop` signs on each side and verifies on the other, for ES256,
PS256 (and both ML-DSA parameter sets with `pqc`) in both directions, and cross-checks
AEAD and HMAC.

To add a provider to the repository's own matrix, push it into the
`providers()` helpers in `tests/test_crypto_providers.rs` and
`tests/test_crypto_provider_e2e.rs`. The E2E suite then runs issuer →
relay flows (ES256, PS256 and HMAC tokens; MoQT scope authorization;
pinned-issuer resolver; DPoP-bound tokens with forged-proof rejection;
algorithm confusion; bit-flip tampering) for every provider pair.

### 7.5 CI

Add a job like the `boringssl` job in `.github/workflows/ci.yml`. It
should install the library's build dependencies, then run
`cargo clippy --features <name> -- -D warnings` and
`cargo test --features <name>`.

---

## 8. Test inventory

| File | Covers |
|---|---|
| `src/crypto/conformance.rs` | The reusable conformance suite (§7.4) |
| `tests/test_crypto_providers.rs` | Conformance and interop for every compiled provider; default-provider resolution and freezing; per-key binding; ES256/PS256/HMAC policy (lengths, RSA bounds, mismatched pairs, PEM labels, verify-only keys); DER framing |
| `tests/test_crypto_provider_e2e.rs` | Issuer → relay flows across every provider pair (§7.4) and COSE_Encrypt0 |
| `tests/test_crypto_provider_install.rs` | Installs a counting provider and drives the public API end to end. Asserts that every primitive (both digests, HMAC, RNG, key generation and import, sign, verify, AEAD seal and open) reaches the installed provider, so no code path bypasses it |
| `tests/test_crypto_pqc.rs` | `pqc` only: RFC 9881 example key on every provider, pinned deterministic RustCrypto signature verified by every provider, ML-DSA-65 and ML-DSA-87 issuer → relay flows across provider pairs with bit-flip tampering, wrong key, ML-DSA↔ES256 and 65↔87 confusion, `AdmissionPolicy` allow-listing, resolver flow, length/encoding/PEM-label policy |
| `tests/test_crypto_wycheproof.rs` | `pqc` only: Wycheproof ML-DSA-65/87 `verify` and `sign_seed` vectors on every provider (see §9, Assurance) |
| `tests/test_vectors.rs` | Published vectors reproduce byte for byte (pinned to RustCrypto); default-provider ES256 output verifies under the vector key |
| `tests/test_fips.rs` | Every build: `FIPS_ENFORCED`/`require_fips_mode` match the build, RNG-backed JTIs, fresh Encrypt0 nonces, HMAC key floor. With `fips`: every way of binding a key to RustCrypto (install, generate, import, HMAC, ML-DSA) is refused |

Run the full matrix locally:

```sh
cargo test                       # RustCrypto default
cargo test --features boringssl  # BoringSSL default, RustCrypto also exercised
cargo test --features pqc                 # + ML-DSA on RustCrypto
cargo test --features pqc,boringssl       # + ML-DSA on BoringSSL, cross-provider
cargo test --features qp-trie,async,tokio,boringssl,pqc  # everything but fips
cargo test --features fips,pqc            # FIPS mode; Linux + Go only (§10)
```

---

## 9. Post-quantum signatures (ML-DSA)

The `pqc` feature adds two algorithm types that sign CWTs with ML-DSA
(FIPS 204), pure mode, empty context string (RFC 9964):

| Type | COSE alg | NIST category | Use |
|---|---:|---:|---|
| `MlDsa65Algorithm` | -49 (`ALG_ML_DSA_65`) | 3 | General-purpose default |
| `MlDsa87Algorithm` | -50 (`ALG_ML_DSA_87`) | 5 | NSA CNSA 2.0 (National Security Systems) |

Both plug into the same pipeline as ES256: `encode_token`, `Decoder`,
`KeyResolver` and `AdmissionPolicy` all work unchanged. The two types
have identical constructors.

```toml
cat-token = { version = "0.3", features = ["pqc"] }               # RustCrypto ML-DSA
cat-token = { version = "0.3", features = ["pqc", "boringssl"] }  # BoringSSL ML-DSA
```

```rust
use cat_token::crypto::MlDsa87Algorithm;
use cat_token::*;

let issuer = MlDsa87Algorithm::from_private_key_pem(&pem)?;     // seed-form PKCS#8
let relay  = MlDsa87Algorithm::from_public_key_der(&spki_der)?; // or from_public_key_bytes
let wire   = encode_token(&token, &issuer)?;
let ok     = Decoder::with_algorithm(&relay).decode(&wire)?;
```

### Why these parameter sets, and why opt-in

This follows the IETF and NSA guidance as of December 2026 (details in
[PQC.md](PQC.md)):

- RFC 9964 (ML-DSA for JOSE and COSE) is published. ML-DSA-65 is the
  parameter set the `ml-dsa` crate recommends as the best
  security/size balance. ML-DSA-87 is the only one CNSA 2.0 permits.
  ML-DSA-44 (category 2) isn't implemented.
- SLH-DSA (draft-ietf-cose-sphincs-plus) isn't implemented. Its
  signatures are 7.8–17 KB, too large for tokens carried in headers or
  MoQT setup parameters.
- PQ/T hybrid composites (draft-ietf-jose-pq-composite-sigs, e.g.
  ML-DSA-65-ES256) are still a working-group draft. They will fit the
  same `CryptographicAlgorithm` shape (one alg ID, one `COSE_Sign1`
  signature) once the draft is stable.
- PQUIP prioritises key exchange ("harvest now, decrypt later") over
  signatures. cat-token has no key exchange (`COSE_Encrypt0` uses a
  pre-shared AES key, and AES-256 is already quantum-safe), and tokens
  are short-lived. Signatures matter most for long-lived issuer keys.

ML-DSA is **not** in the CTA-5007-B / CAT-4-MOQT algorithm set, so it
is behind a feature flag and is never accepted implicitly. A relay only
accepts `-49` or `-50` when it is configured with a key of that
parameter set. Pin the accepted set with
`AdmissionPolicy::with_allowed_algorithms` during migration. DPoP
proofs stay ES256/PS256; JWK/COSE_Key AKP encoding isn't implemented
yet.

### Sizes

| | ES256 | ML-DSA-65 | ML-DSA-87 |
|---|---:|---:|---:|
| Public key | 65 B (SEC1) | 1952 B | 2592 B |
| Signature | 64 B | 3309 B | 4627 B |
| Typical publisher token | ~250 B | ~3.5 KB | ~4.8 KB |

The default `MAX_TOKEN_SIZE` / `AdmissionPolicy` cap is 16 KiB, so
ML-DSA tokens are accepted as is. Check intermediate limits (HTTP
header sizes, MoQT parameter lengths) on the path to your relay.

### Performance

`cargo bench --bench crypto_bench --features pqc[,boringssl]`, macOS
arm64, release build, 64-byte message:

| | RustCrypto | BoringSSL |
|---|---:|---:|
| ES256 sign | 102 µs | 10.8 µs |
| ES256 verify | 175 µs | 27.0 µs |
| ML-DSA-65 sign | 209 µs | 125 µs |
| ML-DSA-65 verify | 52.0 µs | 32.0 µs |
| ML-DSA-87 sign | 305 µs | 148 µs |
| ML-DSA-87 verify | 77.9 µs | 53.7 µs |

Verification is the relay hot path. On RustCrypto both parameter sets
verify faster than ES256 (3.4× and 2.2×). On BoringSSL, ML-DSA-65
verifies at about ES256 speed and ML-DSA-87 at about half. Signing is
the issuer's cost: 2–3× ES256 on RustCrypto and 12–14× on BoringSSL.
ML-DSA signing is rejection-sampled, so individual signing times vary
around these means.

### Key encodings

Keys use the RFC 9881 encodings, and `crypto::mldsa` accepts exactly one
byte string per parameter set:

- **Public:** SPKI with OID `id-ml-dsa-65` (2.16.840.1.101.3.4.3.18) or
  `id-ml-dsa-87` (…3.19), no parameters: 1974 / 2614 bytes total.
  `from_public_key_bytes` takes the raw 1952 / 2592-byte key (the COSE
  AKP `pub` value) and wraps it.
- **Private:** PKCS#8 v1 with the 32-byte `seed [0]` choice, 54 bytes
  total. The `expandedKey` and `both` forms are rejected. The seed is
  the RFC 9881 recommended format and the only one that can't encode an
  inconsistent key.
- A key for one parameter set is never accepted as the other. The OIDs
  differ, and the policy layer checks the parameter set the provider
  reports back.

The helpers (`mldsa::{public_key_from_spki, spki, seed_from_pkcs8,
pkcs8}`, keyed by `MlDsaParameterSet`) are public. Both providers parse
keys with them rather than with their library's own DER code, so
acceptance is byte-for-byte identical across backends. A new provider
should do the same.

### Provider implementations

| | RustCrypto | BoringSSL |
|---|---|---|
| Library | RustCrypto `ml-dsa` 0.1.2 (pure Rust, `zeroize` on) | BoringSSL `MLDSA65_*` / `MLDSA87_*` |
| Signing | Deterministic (FIPS 204 Alg. 2, `rnd = 0`) | Hedged (fresh `rnd`) |
| Private key wipe | `ml-dsa` zeroizes seed and expanded key | Whole `MLDSAxx_private_key` struct is `OPENSSL_cleanse`d on drop |
| Public key / verify | `ml_dsa::VerifyingKey` | `boring::mldsa::MlDsaPublicKey` |

Both backends are generic over the parameter set: one signer and one
verifier implementation each, instantiated for 65 and 87.

**Why the BoringSSL private key uses raw `boring-sys`.** `boring`
5.6.1's `mldsa::MlDsaPrivateKey` cleanses only the 32-byte seed in its
`Drop`. The expanded key (`s1`, `s2`, `t0`, `K`: ~24 KiB for 65, ~34 KiB
for 87) is freed without being wiped. The provider therefore drives
`MLDSAxx_private_key_from_seed` / `MLDSAxx_sign` through `boring-sys`
(already in the build, no extra compilation) and wipes the whole struct
itself. This is the only `unsafe` in the provider. Each call is
annotated, and the conformance KAT plus the interop suite cover it. If
upstream fixes the wipe, switch to the safe wrapper.

**On `ml-dsa`.** It is maintained in the RustCrypto `signatures`
repository alongside `ecdsa`/`ed25519`, and passes the Wycheproof
ML-DSA vectors in its own CI. It is pre-1.0 and has not had an
independent audit; `cargo deny` reports no advisories against 0.1.2.
It is built on the newer RustCrypto generation (`signature` 3,
`digest` 0.11), so `pqc` builds carry a second copy of those crates
next to the `p256`/`rsa` ones. `cargo deny` flags these as duplicate
warnings, not errors. Deployments that want a more widely deployed
implementation should build with `pqc,boringssl`.

### Assurance

- For both parameter sets, the RFC 9881 example seed `00..1f` expands to
  the published LAMPS example public key on both providers (SPKI SHA-256
  `b8b62131…c52d` for 65, `07e57c4f…a642` for 87). These are two
  independent implementations agreeing with an external vector.
- Signatures cross-verify in both directions (`check_interop`, and the
  E2E matrix in `tests/test_crypto_pqc.rs`).
- The RustCrypto deterministic signature over a fixed message is pinned
  for each parameter set, so a dependency upgrade that changes output
  fails CI.
- **Wycheproof** (C2SP, vendored in `tests/test_data/wycheproof/` with
  blob hashes): all 451 ML-DSA-65/87 verification vectors run through
  the public `MlDsa*Algorithm` API on every provider. That covers
  infinity-norm violations, malformed hint encodings, boundary and
  many-step cases, wrong lengths and zero public keys. Context-bound
  signatures must be rejected by the empty-context API. From the
  `sign_seed` files, both providers reproduce every published public key
  from its seed, and our PKCS#8 encoder matches Wycheproof's byte for
  byte. Wrong-length seeds are refused. RustCrypto reproduces every
  deterministic empty-context signature exactly. BoringSSL, which signs
  hedged, verifies them. Vectors that exist only as external-μ or with an
  explicit `rnd` are out of reach of a message-level API and are
  skipped.

---

## 10. FIPS mode

`--features fips` builds BoringSSL as its FIPS module in FIPS mode
(`boring/fips`) and makes cat-token refuse to run cryptography anywhere
else. It is **defence in depth, not a FIPS 140 validation claim**: the
module is built from the BoringSSL revision that `boring-sys` 5.6.1
vendors, which is not a revision on a NIST certificate.

### What the feature enforces

| Rule | Where |
|---|---|
| Only providers whose `fips_mode()` is true may run. RustCrypto and custom providers (unless they report FIPS mode) are refused | `install_default`; every `*_with_provider` / `generate_with_provider` constructor for ES256, PS256 and ML-DSA; each HMAC `sign` / `verify` (its constructors cannot fail) |
| The built-in default must really be in FIPS mode | `default_provider()` panics on first use otherwise, for example when a non-FIPS BoringSSL was linked through `BORING_BSSL_FIPS_PATH` |
| COSE_Encrypt0 nonces are generated inside the module | `aead_seal_random_nonce` uses BoringSSL's `EVP_aead_aes_*_gcm_randnonce` (FIPS 140-3 IG C.H) in every build, not only with `fips` |
| HMAC keys are at least 112 bits (`FIPS_MIN_HMAC_KEY_BYTES` = 14) | HMAC `sign` / `verify` |
| Random values come from the module's DRBG | key generation, Encrypt0, `generate_jti`, `HmacSha256Algorithm::generate_key` |

Call `cat_token::crypto::require_fips_mode()` on the startup path. It
returns an error, rather than panicking later, if the binary was built
without `fips` or BoringSSL is not in FIPS mode. `crypto::FIPS_ENFORCED`
tells code at compile time whether the policy is on.

ML-DSA (`pqc`) is allowed. BoringSSL builds ML-DSA inside the FIPS
module, and FIPS 204 is an approved standard. Whether a given BoringSSL
certificate covers it depends on the revision.

### What still runs outside the module

Only work on public values, the same as under `boringssl` (§5): `p256`
and `rsa` parse public keys for the public API types and as a
cross-check, and the crate enforces the RSA modulus bounds. CBOR, COSE
structure building and claim evaluation are not cryptography. The
`rsa`, `p256`, `sha2`, `hmac` and `aes-gcm` crates stay linked because
RustCrypto is always compiled. The policy keeps them from being used for
any cryptographic operation.

### Building

The FIPS build runs BoringSSL's `delocate` tool, which handles ELF
assembly only, so it **does not build on macOS**. It needs:

- Linux (x86-64 or arm64)
- clang and clang++ (`boring-sys` forces them and ignores `CC`/`CXX`),
  `libclang`, cmake
- Go at least the version in the vendored BoringSSL `go.mod`
  (1.27 for `boring-sys` 5.6.1)

From macOS, use a container:

```dockerfile
FROM rust:1-trixie
RUN apt-get update && apt-get install -y --no-install-recommends \
      clang libclang-dev cmake && rm -rf /var/lib/apt/lists/*
RUN curl -fsSL https://go.dev/dl/go1.27.0.linux-arm64.tar.gz | tar -C /usr/local -xz
ENV PATH=/usr/local/go/bin:$PATH
```

```sh
docker build -t cat-token-fips .
docker run --rm -v "$PWD":/src:ro -v cat-fips-target:/target \
  -e CARGO_TARGET_DIR=/target -w /src cat-token-fips \
  cargo test --features fips,pqc
```

The CI `fips` job runs clippy and the full suite this way on
`ubuntu-latest`. `--all-features` includes `fips`, so on macOS name the
other features explicitly (see the README).

### Moving to a validated module

A FIPS 140-3 claim needs the exact BoringSSL revision and toolchain named
in a certificate's security policy. `boring-sys` can build that source
(`BORING_BSSL_FIPS_SOURCE_PATH`) or link a pre-built copy
(`BORING_BSSL_FIPS_PATH`, plus `BORING_BSSL_FIPS_INCLUDE_PATH`).
Certified revisions are usually older than the API `boring` 5 expects,
so check that the bindings compile against them first. The claim belongs
to whoever builds and ships the binary, not to this crate.
