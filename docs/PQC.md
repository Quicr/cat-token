# Post-quantum cryptography in cat-token

This document explains the quantum threat to CAT tokens, summarises the
IETF and NSA (CNSA 2.0) guidance as of December 2026, and states exactly
what cat-token does and does not cover. For the provider-level mechanics
(key encodings, BoringSSL/RustCrypto implementation details, assurance)
see [CRYPTO-PROVIDERS.md §9](CRYPTO-PROVIDERS.md#9-post-quantum-signatures-ml-dsa).

**Summary.** With the `pqc` feature, cat-token can sign and verify CWTs
with ML-DSA-65 and ML-DSA-87 (FIPS 204, COSE algs -49 and -50, RFC 9964)
on both the RustCrypto and BoringSSL providers. That meets the IETF's
recommended path for post-quantum COSE signatures. ML-DSA-87 token
signatures meet the CNSA 2.0 signature requirement. A deployment as a
whole is still **not** CNSA 2.0 compliant: CNSA 2.0 also requires
SHA-384/512 and a FIPS-validated module, and DPoP proofs, HMAC tokens
and the CAT claim hashes stay as the spec defines them. See
[§5](#5-compliance-matrix).

---

## 1. Threat model

A cryptographically relevant quantum computer (CRQC) breaks the
public-key algorithms cat-token uses today and weakens, but doesn't
break, its symmetric ones:

| Primitive | Used for | CRQC impact | Status |
|---|---|---|---|
| ES256 (ECDSA P-256) | Token signatures, DPoP proofs | Broken (Shor) | Forgeable |
| PS256 (RSA-PSS) | Token signatures | Broken (Shor) | Forgeable |
| ML-DSA-65 | Token signatures (`pqc`) | None known | Quantum-resistant, NIST category 3 |
| ML-DSA-87 | Token signatures (`pqc`) | None known | Quantum-resistant, NIST category 5 (CNSA 2.0) |
| HMAC-SHA-256 | MAC'd tokens | Grover: ~128-bit | Quantum-resistant |
| AES-256-GCM | COSE_Encrypt0 | Grover: ~128-bit | Quantum-resistant |
| AES-128-GCM | COSE_Encrypt0 | Grover: ~64-bit | Weakened; prefer AES-256 |
| SHA-256 / SHA-512/256 | `catu`/`cath` matching, JWK thumbprints, DPoP `ath` | Grover/BHT: collision ~85-bit, preimage ~128-bit | Adequate for these uses |

What this means for CAT specifically:

- **No "harvest now, decrypt later" exposure in the crate.** The main
  near-term quantum risk is recording key exchanges today and decrypting
  them later. cat-token performs no key exchange: `COSE_Encrypt0` uses a
  pre-shared AES key that the deployment distributes out of band.
  Transport confidentiality belongs to TLS/QUIC (see §6).
- **The risk is forgery, and only after a CRQC exists.** A captured
  ES256 token can't be forged retroactively in any useful way, because
  tokens expire in minutes to hours. What matters is the **issuer
  signing key**: once a CRQC can recover it from its public key, an
  attacker can mint arbitrary tokens. Long-lived issuer keys and trust
  anchors are therefore what needs migrating, ahead of any CRQC.
- **Relays are the long pole.** Issuers can switch algorithms quickly.
  Relays have to accept the new algorithm first, so relay support should
  ship well before issuers flip.

---

## 2. IETF guidance

| Document | What it says | Status (Dec 2026) | cat-token |
|---|---|---|---|
| **RFC 9964**, ML-DSA for JOSE and COSE | ML-DSA-44/65/87 as COSE algs -48/-49/-50; new AKP key type (kty 7); pure mode, empty context by default | Published (Proposed Standard) | **ML-DSA-65 and ML-DSA-87 implemented** (`pqc`); ML-DSA-44 not |
| **RFC 9881**, ML-DSA in X.509 | SPKI/PKCS#8 encodings and OIDs; seed-form private keys recommended | Published | Implemented; seed form only |
| draft-ietf-cose-sphincs-plus, SLH-DSA for JOSE/COSE | Hash-based signatures, very conservative, 7.8–17 KB | Internet-Draft | Not implemented (size) |
| draft-ietf-jose-pq-composite-sigs | PQ/T hybrids under one alg ID, e.g. ML-DSA-65-ES256 | WG draft, not at IESG | Not implemented (draft unstable) |
| PQUIP *PQC for Engineers* and *Hybrid Signature Spectrums* | Migrate key exchange first; prefer ML-DSA for general signatures; hybrids must resist stripping and separability | Published / RFC Editor queue | Followed (see §1, §4) |

The IETF recommendations that shaped this design:

1. **Use ML-DSA for general-purpose signatures.** Keep SLH-DSA for
   cases where signature size doesn't matter. CAT tokens travel in HTTP
   headers and MoQT setup parameters, so size matters.
2. **Prefer the seed private-key format** (RFC 9881). cat-token accepts
   only the seed form, so no imported key can be internally
   inconsistent.
3. **Hybrids should be composites, not two independent signatures.**
   This avoids stripping attacks, where an attacker removes the PQ half
   and leaves a valid classical-only token. Composite algorithms are one
   COSE alg ID and one signature value, so they will slot into
   `COSE_Sign1` and the existing `CryptographicAlgorithm` trait without
   pipeline changes once the draft stabilises.
4. **Algorithm agility.** Relays should pin the accepted set
   explicitly, never "accept whatever the header says". cat-token
   already binds the header `alg` to the key's algorithm, and
   `AdmissionPolicy::with_allowed_algorithms` pins the set.

---

## 3. NSA guidance (CNSA 2.0)

NSA's Commercial National Security Algorithm Suite 2.0 applies to US
National Security Systems (NSS) and the vendors that supply them. It is
stricter than the IETF baseline:

| Function | CNSA 2.0 requirement |
|---|---|
| Digital signatures (general) | **ML-DSA-87** (FIPS 204, category 5), all classification levels |
| Software/firmware signing | LMS or XMSS (NIST SP 800-208); ML-DSA-87 also allowed |
| Key establishment | ML-KEM-1024 (FIPS 203) |
| Symmetric encryption | AES-256 |
| Hashing | SHA-384 or SHA-512 |

The transition milestones NSA has published are by product category:

- software/firmware signing and networking equipment: CNSA 2.0
  preferred from 2025, exclusive by 2030;
- web browsers, servers and cloud services, and operating systems:
  exclusive by 2033;
- all NSS quantum-resistant by 2035.

Treat these dates as indicative. Check them against NSA's current
CNSA 2.0 FAQ and CNSSP 15 before relying on them for a procurement
decision.

Points that matter for cat-token:

- **Use `MlDsa87Algorithm` for NSS.** Only ML-DSA-87 is approved there.
  ML-DSA-65 meets the IETF and commercial baseline, not the NSS one.
  Relays serving NSS should allow-list `-50` only, so a downgraded -49
  token is rejected before signature verification.
- **SHA-256-based constructions** (HMAC-SHA-256, `catu`/`cath` SHA-256
  matching, JWK thumbprints) are outside CNSA 2.0's hash list. Most of
  these are fixed by CTA-5007-B and RFC 7638, not chosen by this crate.
- **AES-256-GCM** for `COSE_Encrypt0` is compliant. AES-128-GCM is not.

---

## 4. How cat-token supports post-quantum signatures

| Capability | How |
|---|---|
| ML-DSA token signing and verification | `MlDsa65Algorithm` (COSE `-49`) and `MlDsa87Algorithm` (COSE `-50`, CNSA 2.0), `pqc` feature |
| Two independent implementations | RustCrypto `ml-dsa` 0.1.2 (pure Rust) and BoringSSL `MLDSA65_*` (`pqc,boringssl`) |
| Standard key formats | RFC 9881 SPKI and seed-form PKCS#8, PEM or DER; raw public key (the COSE AKP `pub` value) via `from_public_key_bytes` |
| Fail-closed policy | Exact signature and key lengths per parameter set (3309/1952 B, 4627/2592 B); canonical encodings only; key↔alg and key↔parameter-set binding; verify-only keys can't sign |
| Explicit relay opt-in | `-49`/`-50` is only accepted by a decoder holding a key of that parameter set; `AdmissionPolicy` pins the set |
| Key hygiene | Seed and expanded key zeroized on drop on both providers (the BoringSSL path wipes the full ~24 KiB expanded key, which `boring` itself does not) |
| Assurance | RFC 9881 example key KAT on both providers, cross-provider interop, pinned deterministic signature, tamper/length/confusion checks (see CRYPTO-PROVIDERS.md §9) |
| Pluggable backends | Any `CryptoProvider` can add ML-DSA by implementing `SignatureAlgorithm::MlDsa65` / `MlDsa87` and passing `crypto::conformance` |

### Migration recipe

1. **Relays first.** Build with `pqc` (and `boringssl` if you want the more
   widely deployed, faster backend). Add the issuer's ML-DSA public key (65, or 87 for CNSA 2.0) to
   the `KeyRingResolver` next to the existing ES256 key, under a
   separate `kid`.
2. **Pin the accepted algorithms.** Use
   `AdmissionPolicy::with_allowed_algorithms(vec![ALG_ES256, ALG_ML_DSA_65])`
   during the overlap, then `vec![ALG_ML_DSA_65]` once every issuer has
   switched.
   Relay cost is not a blocker. On RustCrypto, ML-DSA-65 / -87 verify
   in 52 / 78 µs (ES256 takes 175 µs). On BoringSSL they take 32 / 54 µs
   (ES256 takes 27 µs). See CRYPTO-PROVIDERS.md §9.
3. **Issuers switch.** Sign with `MlDsa65Algorithm` or `MlDsa87Algorithm`.
   Tokens grow from about 250 B to about 3.5 KB (65) or 4.8 KB (87), under the 16 KiB default cap. Check HTTP
   header limits, CDN header limits and MoQT parameter sizes along the
   path.
4. **Retire the classical key.** Remove ES256 from the resolver and the
   allow-list. A relay that still accepts ES256 can be attacked with a
   forged ES256 token once a CRQC exists, whatever algorithm the issuer
   uses.

---

## 5. Compliance matrix

| Requirement | IETF baseline | CNSA 2.0 | cat-token today |
|---|---|---|---|
| PQ token signature | ML-DSA (RFC 9964) | ML-DSA-87 | ✅ ML-DSA-65 and ML-DSA-87 |
| PQ DPoP proofs | ML-DSA JWK (AKP) | ML-DSA-87 | ❌ DPoP is ES256/PS256 only |
| Hybrid PQ/T signatures | Composite (draft) | Not required | ❌ Waiting on draft-ietf-jose-pq-composite-sigs |
| Symmetric encryption | AES-128/256 | AES-256 | ✅ AES-256-GCM available · ⚠️ AES-128-GCM also accepted |
| MAC | HMAC-SHA-256 | HMAC-SHA-384/512 | ⚠️ HMAC-SHA-256 only (CTA-5007-B alg 5) |
| Claim hashing | SHA-256 (CTA-5007-B) | SHA-384/512 | ⚠️ Fixed by the CAT spec |
| Key establishment | ML-KEM / X25519MLKEM768 in TLS | ML-KEM-1024 | n/a: out of scope, transport layer |
| FIPS-validated module | — | Required for NSS | ❌ `boring`'s `fips` feature not wired up |

✅ supported · ⚠️ partial or spec-constrained · ❌ not supported

---

## 6. Scope

### In scope

- **CWT token signatures.** Issuing and verifying CAT tokens with
  ML-DSA-65 and ML-DSA-87, on every compiled provider, through the standard
  `encode_token` / `Decoder` / `KeyResolver` / `AdmissionPolicy` APIs.
- **Key import and export** in the RFC 9881 formats (PEM/DER SPKI,
  seed-form PKCS#8) and as the raw COSE AKP public key.
- **Provider contract** for both ML-DSA parameter sets, so additional backends can
  implement it and be checked by `crypto::conformance`.
- **Symmetric primitives already at a quantum-safe strength**:
  AES-256-GCM `COSE_Encrypt0`, and HMAC-SHA-256 as a MAC.

### Out of scope (and why)

| Item | Why |
|---|---|
| **TLS/QUIC key exchange** (ML-KEM, X25519MLKEM768) | Belongs to the transport stack (rustls, quiche, BoringSSL TLS) that carries tokens, not to the token library. Deploy hybrid key exchange there to address harvest-now-decrypt-later. |
| **`cattpk` / X.509 certificate chains** | cat-token pins a peer's SPKI; whether that SPKI is PQ depends on the PKI and TLS stack. ML-DSA SPKIs pin like any other byte string, but chain validation of ML-DSA certificates isn't implemented. |
| **Key distribution for `COSE_Encrypt0`** | The AES key is pre-shared by the deployment. If it's distributed over a KEM, that KEM is the deployment's choice. |
| **SLH-DSA, FN-DSA, LMS/XMSS** | SLH-DSA signatures (7.8–17 KB) are too large for tokens; FN-DSA (FIPS 206) has no COSE registration yet; LMS/XMSS are stateful and meant for firmware signing, not high-rate token issuance. |
| **Changing CTA-5007-B fixed algorithms** (SHA-256 claim hashing, HMAC 256/256) | These are defined by the CAT specification. Changing them would break interoperability. That needs a spec revision, not a library flag. |

### Not yet implemented, but in scope (candidates)

| Item | Effort | Trigger |
|---|---|---|
| ML-DSA-44 (alg -48) | Small | Size-constrained paths |
| ML-DSA DPoP proofs (JWK AKP key type, RFC 9964 §5) | Medium: JWK parsing, thumbprints, DPoP alg allow-list | Clients with PQ keys |
| Composite ML-DSA-65-ES256 | Medium: composite encoding per draft | draft-ietf-jose-pq-composite-sigs reaching IESG |
| FIPS build (`boring/fips`) | Medium: FIPS BoringSSL toolchain in CI | Compliance requirement |
| Wycheproof/ACVP ML-DSA vectors in-tree | Small | Next hardening pass |
| CAT-4-MOQT profile registration of -49 / -50 | Spec work | Working-group consensus |

---

## 7. References

- RFC 9964: ML-DSA for JOSE and COSE
- RFC 9881: Algorithm Identifiers for ML-DSA in X.509
- FIPS 204: Module-Lattice-Based Digital Signature Standard
- draft-ietf-cose-sphincs-plus: SLH-DSA for JOSE and COSE
- draft-ietf-jose-pq-composite-sigs: PQ/T Hybrid Composite Signatures for JOSE and COSE
- draft-ietf-pquip-pqc-engineers: Post-Quantum Cryptography for Engineers
- draft-ietf-pquip-hybrid-signature-spectrums: Hybrid signature spectrums
- NSA, *Announcing the Commercial National Security Algorithm Suite 2.0* and the CNSA 2.0 FAQ
- CNSSP 15: Use of Public Standards for Secure Information Sharing
