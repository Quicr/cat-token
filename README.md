<p align="center">
  <img src="logo.svg" alt="CAT for MOQ Logo" width="240">
</p>


**Linux** [![Ubuntu](https://github.com/Quicr/cat-token/actions/workflows/ci.yml/badge.svg?branch=main&event=push)](https://github.com/Quicr/cat-token/actions/workflows/ci.yml?query=branch%3Amain+os%3Aubuntu-latest) | **macOS** [![macOS](https://github.com/Quicr/cat-token/actions/workflows/ci.yml/badge.svg?branch=main&event=push)](https://github.com/Quicr/cat-token/actions/workflows/ci.yml?query=branch%3Amain+os%3Amacos-latest) | **Windows** [![Windows](https://github.com/Quicr/cat-token/actions/workflows/ci.yml/badge.svg?branch=main&event=push)](https://github.com/Quicr/cat-token/actions/workflows/ci.yml?query=branch%3Amain+os%3Awindows-latest) | [![License](https://img.shields.io/badge/License-BSD_2--Clause-blue.svg)](https://opensource.org/licenses/BSD-2-Clause)

Rust implementation of a **strict, fail-closed profile** of
[Common Access Token for Media Over QUIC Transport (CAT-4-MOQT)](https://github.com/moq-wg/CAT-4-MOQT)
built on [CTA-5007-B](https://shop.cta.tech/products/common-access-token).
This is not a full CTA-5007-B recipient: anywhere the base spec allows
multiple encodings of the same semantic content, this crate accepts one
form and rejects the rest. See [docs/PROFILE.md](docs/PROFILE.md) for the
supported-form matrix, the authorization contract, and interoperability
non-goals.

## Installation

```bash
cargo add cat-token
```

## Features

- Strict narrow-profile CAT recipient over CBOR/CWT (single-form parser, fail-closed authorization; see [docs/PROFILE.md](docs/PROFILE.md))
- MOQT-specific claims: namespace/track authorization with binary matching
- DPoP (Demonstrating Proof-of-Possession) — CWT profile (draft-nandakumar-moq-generic-dpop-proof-00) and RFC 9449 JWT compact form
- Cryptographic algorithms: HMAC-SHA256, ES256, PS256
- Pluggable crypto backend: RustCrypto (default) or BoringSSL (`boringssl` feature); new libraries plug in via the `CryptoProvider` trait (see [docs/CRYPTO-PROVIDERS.md](docs/CRYPTO-PROVIDERS.md))
- Opt-in post-quantum signatures: ML-DSA-65 and ML-DSA-87 (RFC 9964; ML-DSA-87 for CNSA 2.0) with the `pqc` feature; IETF/NSA guidance and scope in [docs/PQC.md](docs/PQC.md)
- COSE_Encrypt0 encryption (AES-128-GCM, AES-256-GCM)
- URI and header matching with exact, prefix, suffix, contains, regex (POSIX ERE), SHA-256, and SHA-512/256 match types
- Geographic claims: coordinates (catgeocoord), geohash, altitude, ISO 3166 region codes
- Network claims: IPv4/IPv6 addresses and prefixes (RFC 9164), ASN
- X.509 certificate chain matching (cattpk)
- Composite claims: OR, NOR, AND operators with depth-limited evaluation
- Token revalidation and renewal (catr) support
- RFC 8941 Structured Field Values parsing for header matching
- Deterministic CBOR encoding with map key ordering validation
- Bounded resource usage: LRU caches, regex size limits, token size limits
- Key zeroization on drop for sensitive material

## Build

```bash
# Build with MOQT support (default)
cargo build --release

# Build without MOQT (generic CAT only)
cargo build --release --no-default-features --features builtin-trie

# Run all crypto on BoringSSL (needs cmake, a C/C++ compiler, and libclang)
cargo build --release --features boringssl
```

## Feature Flags

| Feature | Default | Description |
|---------|---------|-------------|
| `moqt` | Yes | MOQT-specific claims, scopes, and DPoP validation |
| `builtin-trie` | Yes | Built-in trie for URI pattern matching |
| `qp-trie` | No | Use qp-trie crate instead of built-in trie |
| `async` | No | Async JTI store / replay guard / validator surface |
| `tokio` | No | `authorize_offloaded` via `tokio::task::spawn_blocking` |
| `boringssl` | No | BoringSSL ([cloudflare/boring](https://github.com/cloudflare/boring)) as the default crypto provider |
| `fips` | No | BoringSSL built and enforced in FIPS mode: non-FIPS providers are refused. Defence in depth, not a FIPS 140 validation claim. Linux only; needs Go. See [docs/CRYPTO-PROVIDERS.md](docs/CRYPTO-PROVIDERS.md#10-fips-mode) |
| `pqc` | No | ML-DSA-65 / ML-DSA-87 (FIPS 204, COSE algs -49 / -50) post-quantum token signatures via `MlDsa65Algorithm` / `MlDsa87Algorithm`, on RustCrypto and BoringSSL. See [docs/PQC.md](docs/PQC.md) |

For generic CAT tokens without MOQT, disable the `moqt` feature. See [`examples/generic_cat.rs`](examples/generic_cat.rs) for usage.

## Test

`--all-features` includes `fips`, which builds only on Linux with Go
installed. Elsewhere, name the other features:

```bash
# All tests (every feature but fips)
cargo test --features qp-trie,async,tokio,boringssl,pqc

# FIPS mode (Linux, Go, clang, cmake)
cargo test --features fips,pqc

# Single test by name
cargo test test_dpop_validation --features qp-trie,async,tokio,boringssl,pqc

# Single test file
cargo test --test test_composite_claims --features qp-trie,async,tokio,boringssl,pqc
```

## Benchmark

```bash
# All benchmarks
cargo bench --features qp-trie,async,tokio,boringssl,pqc

# Individual benchmarks
cargo bench --bench crypto_bench --features qp-trie,async,tokio,boringssl,pqc
cargo bench --bench token_bench --features qp-trie,async,tokio,boringssl,pqc
cargo bench --bench cbor_bench --features qp-trie,async,tokio,boringssl,pqc
cargo bench --bench trie_bench --features qp-trie,async,tokio,boringssl,pqc
```

## Examples

```bash
cargo run --example quickstart
cargo run --example generic_cat
cargo run --example server_token_issuer
cargo run --example relay_validator --features moqt
```

## CLI

```bash
# Generate MOQT tokens
cargo run --bin cat-cli -- moqt-token --key private.pem --endpoint relay.example.com
```

## Test vectors

`cat-token` owns the reference vectors for `draft-ietf-moq-c4m`
Appendix A. The `generate-test-vectors` binary drives three modes,
all backed by the same deterministic generator:

```bash
# Emit JSON fixtures (default). Writes tests/test_data/*.json.
cargo run --bin generate-test-vectors --features moqt

# Emit an Appendix-A-shaped markdown block that can be pasted
# verbatim into draft-ietf-moq-c4m.md. Hex fields stay on a single
# line so the draft cannot introduce mid-hex whitespace on paste.
cargo run --bin generate-test-vectors --features moqt -- --emit draft-md

# Verify that the draft's embedded vectors still match cat.rs.
# Default source is https://raw.githubusercontent.com/moq-wg/CAT-4-MOQT/main/draft-ietf-moq-c4m.md.
cargo run --bin generate-test-vectors --features moqt -- --verify
cargo run --bin generate-test-vectors --features moqt -- --verify --from-file /path/to/draft.md
```

CI runs the emitter as a strict self-check on every push, plus an
advisory drift check against the live draft `main`. See
[`docs/TEST-VECTORS.md`](docs/TEST-VECTORS.md) for the full workflow,
determinism guarantees, exit-code semantics, and the list of
recognised vector categories.

## Quick Start

Working end-to-end example ([`examples/quickstart.rs`](examples/quickstart.rs)):

```rust
use cat_token::*;
use chrono::{Duration, Utc};

// 1. Issuer builds and signs a CAT
let key = Es256Algorithm::new_with_key_pair()?;
let token = CatTokenBuilder::new()
    .issuer("https://auth.example.com")
    .audience(vec!["relay.example.com".to_string()])
    .expires_at(Utc::now() + Duration::hours(1))
    .moqt_scope(
        MoqtScopeBuilder::new()
            .publisher()
            .namespace_exact(b"live.example.com")
            .track_prefix(b"/streams/")
            .build(),
    )
    .build()?;
let encoded = encode_token(&token, &key)?;

// 2. Relay decodes + verifies signature
let verified = Decoder::with_algorithm(&key).decode(&encoded)?;

// 3. Relay validates claims. `for_expected_issuers` is mandatory —
//    to intentionally accept any issuer, call
//    `CatTokenValidator::dangerously_any_issuer()` instead.
let validator = CatTokenValidator::for_expected_issuers(["https://auth.example.com"])
    .with_expected_audiences(vec!["relay.example.com".to_string()]);
let validated = verified.validate(&validator)?;

// 4. Relay authorizes a single request against the validated token.
let moqt_validator = MoqtValidator::new();
let request = RelayRequestContext::new(
    "relay.example.com",
    MoqtAction::Publish,
    vec![b"live.example.com".to_vec(), b"streaming-123".to_vec()],
    b"/streams/video".to_vec(),
);
let outcome = moqt_validator.authorize(&validated, &request)?;
println!("Authorized under scope {}", outcome.matched_scope_index());
```

### Strict CDN deployment shape

For fleet-scale relay validators (multiple nodes sharing state), the
constructors below refuse insecure defaults up front:

- [`InMemoryStrictJtiStore::new(freshness_window_seconds, max_entries)`]
  requires a mandatory entry cap; the reference in-memory store is
  now sharded across 16 shards.
- [`MoqtValidator::dpop_strict`] refuses a non-strict JTI store, and
  [`AsyncMoqtValidator::strict`] does the same on the async path.
- [`MoqtValidator::require_dpop`], `require_cattpk`, and
  `require_dpop_replay_tracking` opt the validator into mandatory
  DPoP `cnf`, mandatory X.509 pinning, and JTI commit even when the
  token clears `honor_jti`.
- With the `tokio` feature,
  [`AsyncMoqtValidator::authorize_offloaded`] runs the sync
  pre-commit half (ES256/PS256 verify) on
  `tokio::task::spawn_blocking` so the reactor never blocks on
  signature verification.

## Predefined Roles

```rust
// Publisher: PublishNamespace, Publish
let pub_scope = roles::publisher(b"example.com", b"/live/");

// Subscriber: SubscribeNamespace, Subscribe, Fetch  
let sub_scope = roles::subscriber(b"example.com", b"/vod/");

// Admin: all actions
let admin_scope = roles::admin(b"example.com");

// Read-only: Subscribe, Fetch only
let ro_scope = roles::read_only(b"example.com", b"/archive/");
```

## Standards Compliance

This crate implements a **narrow, deterministic, fail-closed profile** of
CTA-5007-B. It is not a full CTA-5007-B recipient: anywhere the base spec
allows multiple representational forms for the same semantic content, this
crate accepts exactly one form and rejects the rest. See
[`docs/PROFILE.md`](docs/PROFILE.md) for the supported-forms matrix and
per-claim rules.

Note also that:

- `cattpk` is a *pin* post-check that runs after a caller-supplied
  `PathValidator` has authenticated the peer certificate. The crate does not
  implement RFC 5280 path validation; deploy it downstream of a real
  X.509 path validator.
- Distributed replay coherence is out of scope. The bundled `ReplayGuard`
  implementation is in-memory only; production deployments must supply a
  distributed backend behind the `ReplayGuard` trait.

## Security

Security-relevant behaviour (fail-closed defaults, trust boundary between
issuer and relay, DPoP replay retention obligations, metric names, and
alerting guidance) is documented in
[docs/security-model.md](docs/security-model.md).

For vulnerability disclosure, please open a private security advisory on
the repository rather than filing a public issue.

## License

BSD-2-Clause
