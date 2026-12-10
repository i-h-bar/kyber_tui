# Hybrid Signature (ML-DSA-87 + ECDSA P-384) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make `DefaultDsa` a composite of ML-DSA-87 and ECDSA P-384 that verifies only if both component signatures verify, built from a generic `Composite<A, B>` that spec 3 can nest to three components.

**Architecture:** A new `EcdsaP384` implements `Dsa` (hedged RFC 6979, SHA-384, fixed `r || s`, low-s enforced, context carried as a length-prefixed message prefix). A generic `Composite<A, B>` concatenates keys and signatures. Both components sign the same domain-separated message `M'`, which binds a label, the context, the composite public key and a SHA-512 pre-hash of the message. Mirrors the existing `Hybrid<A, B>` KEM.

**Tech Stack:** Rust 2024, RustCrypto `p384` 0.14 (`ecdsa` feature → `ecdsa` 0.17), `ml-dsa` 0.1, `sha2` 0.11, `zeroize` 1, `getrandom` 0.4 `SysRng`.

**Spec:** `docs/superpowers/specs/2026-12-07-hybrid-signature-design.md`

## Global Constraints

- Pure-Rust, maintained crates: `p384` 0.14 (feature `ecdsa`) next to `ml-dsa` 0.1.
- ECDSA over P-384 uses SHA-384 (`p384`'s `DigestAlgorithm` for `NistP384` is `Sha384`).
- Randomness from `getrandom` `SysRng`, for keygen (`Generate::try_generate`) and for signing.
- `cargo clippy --workspace --all-targets` warning-free (workspace denies `pedantic`, `nursery`, `unwrap_used`, `indexing_slicing`, `panic`, ...). Use `split_at_checked` / `get` on untrusted bytes.
- No panic on malformed input.
- No caller changes in `api`, `tui` or `contracts`. Wire-format breaks are fine (not deployed).
- **The owner handles all commits.** Don't commit; leave changes in the working tree.

## Design decisions made by this plan (the spec's "left to the builder")

- **Names:** `scheme::EcdsaP384` (file `scheme/ecdsa_p384.rs`; `scheme::P384` stays the KEM), `scheme::Composite<A, B>`, `scheme::CompositeSecretKey<A, B>` (file `scheme/composite.rs`), alias `MlDsa87EcdsaP384 = Composite<MlDsa87, EcdsaP384>`.
- **Nesting, not N-ary**, as with `Hybrid`: spec 3 writes `Composite<Composite<MlDsa87, SlhDsa…>, EcdsaP384>`.
- **Pre-hash: yes.** `M' = LABEL || u8(len ctx) || ctx || SHA-512(pk_A || pk_B || message)` with `LABEL = b"kyber_tui/composite-sig/v1"`. Pre-hashing keeps SLH-DSA cost flat. Hashing in the composite public key gives the spec's "one label per component pair" generically: a component signature only verifies inside a composite with exactly the same partner key. All parts before the hash are length-prefixed or fixed length, so `M'` is unambiguous.
- **Contexts:** the composite checks `ctx.len() <= 255` itself and also passes `ctx` natively to each component (ML-DSA natively; ECDSA via its prefix).
- **Standalone ECDSA message:** `u8(len ctx) || ctx || message`, fed to the signer as multipart slices (no concatenated copy).
- **Trait additions (as in the KEM plan):** `Dsa::public_key(sk) -> PublicKey` (the composite secret key caches its encoded public key for `M'`, and must rebuild it on decode), and `Dsa::secret_key_to_bytes` returns `Zeroizing<Vec<u8>>`.
- **Zeroization:** `p384` has no zeroize feature; `ecdsa::SigningKey` is `ZeroizeOnDrop` already. Serialized secrets are `Zeroizing`.

## Review Focus

1. **ECDSA signatures with `r`/`s` = 0 or ≥ n** (all-zero, all-`0xff` 96 bytes). Expected: `Err`, no panic. (Task 1 test `malformed_signatures_rejected`.)
2. **Lenient P-384 decoders** — compressed 49-byte keys, identity, wrong-length scalars. Expected: only 97-byte uncompressed keys and 48-byte scalars. (Task 1 test `invalid_keys_rejected`.)
3. **Composite signature of wrong length** (empty, `SIGNATURE_BYTES ± 1`). Expected: `Err`, no panic from splitting. (Task 2 test `malformed_lengths_are_errors`.)
4. **Component signature lifted into a different composite** with another partner key. Expected: fails, because `M'` binds the composite public key. (Task 2 test `component_does_not_verify_with_other_partner_key`.)
5. **Context over 255 bytes** on composite sign and verify. Expected: `Err`. (Task 2 test `oversized_context_is_an_error`.)

---

### Task 1: `Dsa` trait additions and `EcdsaP384`

**Files:**
- Modify: `crates/pqcrypto/Cargo.toml` (`p384` features += `"ecdsa"`)
- Modify: `crates/pqcrypto/src/scheme/mod.rs` (trait, `mod ecdsa_p384;`, re-export, size test)
- Modify: `crates/pqcrypto/src/scheme/mldsa.rs` (new method, `Zeroizing` return)
- Create: `crates/pqcrypto/src/scheme/ecdsa_p384.rs`

**Interfaces:**
- Produces:
  - `Dsa::public_key(sk: &Self::SecretKey) -> Self::PublicKey` (ML-DSA: `sk.verifying_key()`).
  - `Dsa::secret_key_to_bytes(sk) -> zeroize::Zeroizing<Vec<u8>>`.
  - `pub struct EcdsaP384;` (`Clone, Copy, Debug, Default`), `impl Dsa` with `PublicKey = p384::ecdsa::VerifyingKey`, `SecretKey = p384::ecdsa::SigningKey`, `PUBLIC_KEY_BYTES = 97`, `SECRET_KEY_BYTES = 48`, `SIGNATURE_BYTES = 96`, `MAX_CONTEXT_BYTES = 255`.

- [ ] **Step 1: Write the failing tests** in `ecdsa_p384.rs`:
  - `round_trip_and_hedged`: two signatures over the same message/context differ, both are 96 bytes, both verify; other message fails.
  - `context_separates_signatures`: as the ML-DSA test (`purpose-a` ok; `purpose-b` and `""` fail).
  - `oversized_context_is_an_error`: 256-byte context fails sign and verify.
  - `signatures_are_low_s`: 32 signatures all have `!s.is_high()`.
  - `high_s_rejected`: build `(r, n - s)` from a valid signature; `p384`'s own `Verifier` accepts it over the prefixed message, `EcdsaP384::verify` rejects it.
  - `malformed_signatures_rejected`: `[]`, 95, 97, all-zero 96, all-`0xff` 96 → `Err`.
  - `invalid_keys_rejected`: pk `[]`, compressed 49, 97 zeros, wrong prefix, off-curve; sk 48 zeros, 48 `0xff`, 47 bytes → `Err`.
  - `key_serialisation_round_trip`: decoded keys sign/verify; `public_key(&restored_sk)` encodes to the same pk bytes.
  - In `mod.rs::sizes_match_standards`: `EcdsaP384` pk 97, sk 48, sig 96.

- [ ] **Step 2:** `cargo test -p pqcrypto` → fails to compile (`EcdsaP384` undefined).

- [ ] **Step 3: Implement.** Sign with `try_multipart_sign_with_rng(&mut SysRng, &[&[len], ctx, msg])` then `.normalize_s()` (`NistP384::NORMALIZE_S` is `false`, so neither signing nor verifying does it for us). Verify: exact-length check, `Signature::from_slice`, reject `s.is_high()`, then `multipart_verify`. Keys: exact-length checks before `VerifyingKey::from_sec1_bytes` / `SigningKey::from_slice` (both are lenient about length).

- [ ] **Step 4:** `cargo test -p pqcrypto && cargo clippy --workspace --all-targets` → all pass, no warnings.

### Task 2: `Composite<A, B>` and `DefaultDsa`

**Files:**
- Create: `crates/pqcrypto/src/scheme/composite.rs`
- Modify: `crates/pqcrypto/src/scheme/mod.rs` (`mod composite;`, re-exports, alias, `DefaultDsa = MlDsa87EcdsaP384`, sizes)

**Interfaces:**
- Consumes: Task 1's `Dsa::public_key`, `Zeroizing` secret bytes, `EcdsaP384`.
- Produces: `pub struct Composite<A, B>(PhantomData<(A, B)>)` with manual `Clone/Copy/Default/Debug`; `pub struct CompositeSecretKey<A: Dsa, B: Dsa> { a, b, public: Vec<u8> }`; `impl Dsa for Composite<A, B>` with `PublicKey = (A::PublicKey, B::PublicKey)`, sizes = sums, `MAX_CONTEXT_BYTES = min(255, A::MAX, B::MAX)`; `pub type MlDsa87EcdsaP384`.

- [ ] **Step 1: Write the failing tests** in `composite.rs` (type `C = MlDsa87EcdsaP384`):
  - `round_trip_and_hedged`.
  - `both_halves_must_verify`: flipping a byte only in the ML-DSA half, or only in the ECDSA half (byte `MlDsa87::SIGNATURE_BYTES + 1`), fails.
  - `components_do_not_verify_standalone`: each extracted half fails `MlDsa87::verify` / `EcdsaP384::verify` over the original message and context (using component keys from `sk`).
  - `component_does_not_verify_with_other_partner_key`: splice the ML-DSA half into a composite with a fresh ECDSA key that validly signs; still fails.
  - `context_separates_signatures`, `oversized_context_is_an_error`.
  - `malformed_lengths_are_errors`: signatures `[]`, `len ± 1`; pk/sk of wrong length → `Err`.
  - `key_serialisation_round_trip`.
  - `nested_composite_supports_third_component`: `Composite<Composite<MlDsa87, EcdsaP384>, MlDsa44>` (stand-in for SLH-DSA) round-trips, sizes are sums, and corrupting the last component fails.
  - `mod.rs` sizes: `MlDsa87EcdsaP384` pk 2592+97, sk 32+48, sig 4627+96 = 4723; `DefaultDsa` sig = 4723.

- [ ] **Step 2:** `cargo test -p pqcrypto` → fails to compile.

- [ ] **Step 3: Implement.** `M'` as in Design decisions. `verify` checks the total length, splits, runs **both** component verifies unconditionally, then `ra.and(rb)`. `sign` checks each component output length equals its constant (else `SigningFailed`). Switch `DefaultDsa`.

- [ ] **Step 4:** `cargo test --workspace && cargo clippy --workspace --all-targets` → all pass (including `asym::pair` round trips on the new `DefaultDsa`), no warnings.
