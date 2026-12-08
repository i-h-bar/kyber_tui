# Hybrid KEM (P-384 + ML-KEM-1024) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make `DefaultKem` a hybrid of P-384 ECDH and ML-KEM-1024 whose 32-byte AES key is secure if either component is, with a generic combiner that a third KEM (HQC-256) can join later.

**Architecture:** Every `Kem` keeps returning a full-entropy 32-byte `SharedSecret`, so the trait's encapsulate/decapsulate signatures and every caller stay as they are. A new `P384` KEM derives its 32 bytes with HKDF-SHA-384 over `dh || enc || pk_R`. A generic `Hybrid<A, B>` concatenates keys and ciphertexts and runs HKDF-SHA-384 over both secrets, both ciphertexts and both public keys. HQC later means `Hybrid<Hybrid<P384, MlKem1024>, Hqc256>`.

**Tech Stack:** Rust 2024, RustCrypto `p384` 0.14, `ml-kem` 0.3, `hkdf` 0.13, `sha2` 0.11, `zeroize` 1, `getrandom` 0.4 `SysRng`.

**Spec:** `docs/superpowers/specs/2026-12-07-hybrid-kem-design.md`

## Global Constraints

- Pure-Rust, maintained crates only: `p384` 0.14 next to `ml-kem` 0.3. No `pqcrypto-*` crates (RUSTSEC-2026-0161).
- Hashing: SHA-384/SHA-512 or SHA-3 only. This plan uses HKDF-SHA-384 everywhere.
- `cargo clippy --workspace --all-targets` must stay warning-free (`pedantic` = warn).
- Randomness comes from the OS RNG (`getrandom` `SysRng`), via RustCrypto's `Generate::try_generate()`.
- No panic on malformed input from the network. Use `split_at_checked` and explicit length checks, never a bare `split_at` on untrusted bytes.
- Never concatenate or XOR secrets without binding the ciphertexts and public keys.
- Wire-format breaks are fine (not deployed). No changes in `api`, `tui` or `contracts`.
- **The owner handles all commits.** Don't commit. Leave changes in the working tree at the end of each task.

## Design decisions made by this plan (the spec's "left to the builder")

- **How secrets flow:** use the spec's second option. Each component yields a full-entropy 32-byte secret, and `Kem::encapsulate`/`decapsulate` keep their signatures. P-384 offers about 192-bit security, so a 256-bit HKDF output loses nothing.
- **P-384 derivation:** use an equivalent binding construction, not strict RFC 9180 DHKEM. Strict DHKEM outputs 48 bytes (Nsecret), which the 32-byte trait can't carry, and RFC 9180's appendix has no P-384 vectors. Use `HKDF-SHA-384(salt = "kyber_tui/p384-kem/v1", ikm = dh_x(48) || enc(97) || pk_R(97))`, expanded to 32 bytes with empty info.
- **Combiner:** `HKDF-SHA-384(salt = "kyber_tui/hybrid-kem/v1", ikm = ss_A || ss_B || ct_A || ct_B || pk_A || pk_B)`, expanded to 32 bytes. All parts have fixed lengths for a given type, so the encoding is unambiguous.
- **HQC slot:** nesting. Task 2 proves it with a nested hybrid test.
- **Trait additions:** `Kem::public_key(sk)`, because the hybrid's secret-key decoder must rebuild the public bytes it binds. `Kem::secret_key_to_bytes` now returns `Zeroizing<Vec<u8>>`.
- **Zeroization:** `p384` has no zeroize feature to turn on. `elliptic-curve` 0.14 always zeroizes `SecretKey`, `EphemeralSecret` and `ecdh::SharedSecret` on drop.

## Review Focus

1. **Lenient P-384 decoders.** `PublicKey::from_sec1_bytes` accepts 49-byte compressed points, and `SecretKey::from_slice` accepts 24–48-byte slices. Expected: only 97-byte uncompressed public keys and ciphertexts, and only 48-byte scalars, are accepted. (Task 1 tests.)
2. **Truncated or oversized hybrid ciphertexts or keys from the network.** Expected: `Err`, not a panic from `split_at`. (Task 2 tests.)
3. **Tampered ML-KEM half.** ML-KEM uses implicit rejection, so decapsulation returns `Ok` with a *different* key, not `Err`. Expected: tests accept "Err or a different key", and `KeyPair` still rejects the message. (Task 2 tests.)
4. **Stale sessions holding old-format `KeyPair` bytes** (e.g. the api's `Session.server_key_pair`). Expected: `DeserialisationFailed`, not a panic. Task 2's wrong-length key tests cover this.
5. **Adding a third component.** Expected: `Hybrid<Hybrid<_, _>, _>` works with no trait or caller change. (Task 2 nested test.)

---

### Task 1: P-384 KEM, shared HKDF helper and trait additions

**Files:**
- Modify: `crates/pqcrypto/Cargo.toml`
- Create: `crates/pqcrypto/src/scheme/kdf.rs`
- Create: `crates/pqcrypto/src/scheme/p384.rs`
- Modify: `crates/pqcrypto/src/scheme/mod.rs` (trait, `mod` lines, re-exports)
- Modify: `crates/pqcrypto/src/scheme/mlkem.rs` (new trait method, `Zeroizing` return)
- Modify: `crates/pqcrypto/src/asym/secret.rs:574` (`extend_from_slice(&K::secret_key_to_bytes(..))` still works through deref, so check it compiles)

**Interfaces:**
- Produces:
  - `pub(crate) fn hkdf_sha384(label: &[u8], parts: &[&[u8]]) -> SharedSecret` in `scheme/kdf.rs`. It builds `HkdfExtract::<Sha384>::new(Some(label))`, feeds each part with `input_ikm` (no concatenated buffer of secrets), then `finalize()` and `expand(b"", &mut [0u8; 32])`. The expand can't fail for 32 bytes, so an `expect` with that reason is fine.
  - `Kem::public_key(sk: &Self::SecretKey) -> Self::PublicKey`, a new trait method. ML-KEM: `sk.encapsulation_key().clone()`.
  - `Kem::secret_key_to_bytes(sk: &Self::SecretKey) -> zeroize::Zeroizing<Vec<u8>>`, a changed return type.
  - `pub struct P384;` with `impl Kem for P384`, `PublicKey = p384::PublicKey` and `SecretKey = P384SecretKey`.
  - `pub struct P384SecretKey { secret: p384::SecretKey, public: p384::PublicKey }`. The fields are private, and `public` is cached so decapsulation doesn't redo a scalar multiplication.
  - Constants: `PUBLIC_KEY_BYTES = 97`, `CIPHERTEXT_BYTES = 97`, `SECRET_KEY_BYTES = 48`.
  - `scheme::{P384, P384SecretKey}` re-exported from `scheme/mod.rs`.

- [ ] **Step 1: Add dependencies** to `crates/pqcrypto/Cargo.toml`:

```toml
p384 = { version = "0.14", default-features = false, features = ["ecdh", "std"] }
hkdf = "0.13"
sha2 = "0.11"
zeroize = "1"
```

`std` brings in `alloc` (needed for `to_sec1_bytes`) and `getrandom` (needed for `Generate::try_generate`). Run `cargo check -p pqcrypto`. Expected: it compiles.

- [ ] **Step 2: Write the failing tests** in `kdf.rs` and `p384.rs` (`#[cfg(test)] mod tests`):

```rust
// kdf.rs
#[test] fn parts_equal_one_shot_hkdf() {
    // hkdf_sha384(b"L", &[b"ab", b"cd"]) == Hkdf::<Sha384>::new(Some(b"L"), b"abcd").expand(b"", 32 bytes)
}
#[test] fn label_separates() { assert_ne!(hkdf_sha384(b"a", &[b"x"]), hkdf_sha384(b"b", &[b"x"])); }

// p384.rs
#[test] fn round_trip()                 // decapsulate(ct, sk) == ss; ct.len() == 97
#[test] fn encapsulation_is_randomised() // two encapsulations to one pk: ct and ss both differ
#[test] fn wrong_recipient_gets_different_secret() // decapsulate with another keypair's sk: Ok(ss') with ss' != ss
#[test] fn key_serialisation_round_trip() // pk/sk to_bytes -> from_bytes; restored sk decapsulates ct to ss;
                                         // P384::public_key(&restored_sk) bytes == pk bytes
#[test] fn invalid_public_keys_rejected() {
    // For each of: [], 96 bytes, 98 bytes, a valid pk's 49-byte compressed form
    // (p384::PublicKey::to_sec1_point(true)), 97 zero bytes (identity/invalid),
    // a valid 97-byte pk with prefix byte set to 0x02, a valid pk with its last byte ^= 1 (off-curve):
    //   assert!(P384::public_key_from_bytes(&b).is_err());
    //   assert!(P384::decapsulate(&b, &sk).is_err());
}
#[test] fn invalid_secret_keys_rejected() {
    // [0u8; 48] (zero scalar), [0xff; 48] (>= group order), 47 bytes, 24 bytes:
    //   assert!(P384::secret_key_from_bytes(&b).is_err());
}

// mlkem.rs (or the scheme tests)
#[test] fn mlkem_public_key_from_secret() // MlKem1024::public_key(&sk) bytes == keypair's pk bytes
```

- [ ] **Step 3: Run the tests to check they fail.** Run `cargo test -p pqcrypto`. Expected: compile errors (`P384`, `hkdf_sha384` and `public_key` aren't defined yet).

- [ ] **Step 4: Implement `kdf.rs`, the trait changes, the ML-KEM changes and `P384`.**
  - `keypair`: `p384::SecretKey::try_generate()` (map to `GenerationFailed`), with `public = secret.public_key()`.
  - `encapsulate(pk_R)`: `EphemeralSecret::try_generate()` (map to `EncapsulationFailed`). Set `enc = esk.public_key().to_sec1_bytes()` (97 bytes uncompressed, because P-384's `COMPRESS_POINTS = false`) and `dh = esk.diffie_hellman(pk_R)`. Return `hkdf_sha384(P384_KEM_LABEL, &[dh.raw_secret_bytes(), &enc, &pk_R.to_sec1_bytes()])`.
  - `decapsulate(ct, sk)`: if `ct.len() != 97`, return `Err(DecapsulationFailed)`. Otherwise call `PublicKey::from_sec1_bytes(ct)` (this rejects off-curve points and the identity; map errors to `DecapsulationFailed`), do the DH with `sk.secret`, and derive with `pk_R = sk.public`.
  - `public_key_from_bytes`: check the length is 97 first, then `from_sec1_bytes`, mapping errors to `DeserialisationFailed`.
  - `secret_key_from_bytes`: check the length is 48 first, because `from_slice` accepts 24–48 bytes. Then `SecretKey::from_slice` and rebuild `public`.
  - `secret_key_to_bytes`: `Zeroizing::new(sk.secret.to_bytes().to_vec())`.
  - `const P384_KEM_LABEL: &[u8] = b"kyber_tui/p384-kem/v1";`
  - Update the module doc in `scheme/mod.rs` to mention `p384` and the hybrid.

- [ ] **Step 5: Run the tests to check they pass.** Run `cargo test -p pqcrypto` and `cargo clippy -p pqcrypto --all-targets`. Expected: all tests pass and clippy gives no warnings.

- [ ] **Step 6: Leave the changes uncommitted.** The owner commits.

---

### Task 2: Generic `Hybrid<A, B>` combiner

**Files:**
- Create: `crates/pqcrypto/src/scheme/hybrid.rs`
- Modify: `crates/pqcrypto/src/scheme/mod.rs` (`mod hybrid;`, re-exports, alias)

**Interfaces:**
- Consumes: `hkdf_sha384`, `Kem::public_key`, `Kem::secret_key_to_bytes -> Zeroizing<Vec<u8>>` and `P384` from Task 1, plus `MlKem1024`.
- Produces:
  - `pub struct Hybrid<A, B>(PhantomData<(A, B)>);` with `impl<A: Kem, B: Kem> Kem for Hybrid<A, B>`.
  - `PublicKey = (A::PublicKey, B::PublicKey)` and `SecretKey = HybridSecretKey<A, B>`.
  - `pub struct HybridSecretKey<A: Kem, B: Kem> { a: A::SecretKey, b: B::SecretKey, public: Vec<u8> }`. The fields are private, and `public` caches `pk_A || pk_B`, built in `keypair` and `secret_key_from_bytes`.
  - Constants: each is the sum of the component constants.
  - `fn combine(ss_a: &[u8], ss_b: &[u8], ct_a: &[u8], ct_b: &[u8], pk_a: &[u8], pk_b: &[u8]) -> SharedSecret` (module-private). It calls `hkdf_sha384(HYBRID_KEM_LABEL, &[ss_a, ss_b, ct_a, ct_b, pk_a, pk_b])`.
  - `const HYBRID_KEM_LABEL: &[u8] = b"kyber_tui/hybrid-kem/v1";`
  - `pub type P384MlKem1024 = Hybrid<P384, MlKem1024>;` in `scheme/mod.rs`, plus re-exports of `Hybrid` and `HybridSecretKey`.

- [ ] **Step 1: Write the failing tests** in `hybrid.rs` with `type H = P384MlKem1024;`:

```rust
#[test] fn round_trip()  // decapsulate(ct) == ss; ct.len() == H::CIPHERTEXT_BYTES
#[test] fn either_ciphertext_half_changes_key() {
    // ct1, ct2 = two encapsulations to the same pk (ss1 from ct1).
    // Spliced ct2[..97] ++ ct1[97..] and ct1[..97] ++ ct2[97..]:
    //   decapsulate result is Err OR Ok(k) with k != ss1.
    // Bit-flip at index 97 (first ML-KEM byte): Ok(k) with k != ss1 (implicit rejection).
}
#[test] fn combiner_binds_every_input() {
    // Six distinct base slices; for i in 0..6, flip one byte in input i only:
    //   assert_ne!(combine(modified...), combine(base...)).
}
#[test] fn malformed_ciphertext_is_an_error() {
    // lengths 0, CT-1, CT+1, and a full-length ct with byte 0 set to 0x00 (invalid P-384 point):
    //   assert!(H::decapsulate(&b, &sk).is_err());
}
#[test] fn malformed_keys_are_errors() {
    // pk: lengths 0, PK-1, PK+1, and a valid-length pk with the first 97 bytes zeroed -> Err
    // sk: lengths 0, SK-1, SK+1, and a valid-length sk with the first 48 bytes zeroed -> Err
}
#[test] fn key_serialisation_round_trip() // sk/pk bytes round trip; the restored sk decapsulates the original ct to ss
#[test] fn nested_hybrid_supports_third_component() {
    // type N = Hybrid<Hybrid<P384, MlKem1024>, MlKem768>;  // MlKem768 stands in for HQC-256
    // round trip works; N::CIPHERTEXT_BYTES == 97 + 1568 + 1088; N::PUBLIC_KEY_BYTES == 97 + 1568 + 1184
}
```

- [ ] **Step 2: Run the tests to check they fail.** Run `cargo test -p pqcrypto hybrid`. Expected: compile errors (`Hybrid` isn't defined yet).

- [ ] **Step 3: Implement `Hybrid`.**
  - `encapsulate`: encapsulate to each component and hold both secrets in `Zeroizing<SharedSecret>`. The ciphertext is `ct_a || ct_b`. Get the public-key bytes from `A::public_key_to_bytes(&pk.0)` and `B::public_key_to_bytes(&pk.1)`.
  - `decapsulate`: if `ciphertext.len() != Self::CIPHERTEXT_BYTES`, return `Err(DecapsulationFailed)`. Then split at `A::CIPHERTEXT_BYTES`, and split `sk.public` at `A::PUBLIC_KEY_BYTES`.
  - Key (de)serialisation: check the exact length first, then split at the A-size.
  - `secret_key_to_bytes`: build a `Zeroizing::new(Vec::with_capacity(SECRET_KEY_BYTES))` and extend it from both components' `Zeroizing` buffers. With the exact capacity, no reallocation leaves copies behind.
  - `public_key(sk)`: `(A::public_key(&sk.a), B::public_key(&sk.b))`.

- [ ] **Step 4: Run the tests to check they pass.** Run `cargo test -p pqcrypto` and `cargo clippy -p pqcrypto --all-targets`. Expected: all tests pass and clippy gives no warnings.

- [ ] **Step 5: Leave the changes uncommitted.**

---

### Task 3: Switch `DefaultKem` and pin the sizes

**Files:**
- Modify: `crates/pqcrypto/src/scheme/mod.rs:893` (`DefaultKem`) and the `sizes_match_fips` test

**Interfaces:**
- Consumes: `P384` and `P384MlKem1024` from Tasks 1 and 2.
- Produces: `pub type DefaultKem = P384MlKem1024;`. `KeyPair`, `Public`, `Secret` and `EncryptedMessage` pick it up through their default type parameters.

- [ ] **Step 1: Extend `sizes_match_fips`** (consider renaming it to `sizes_match_standards`):

```rust
assert_eq!(P384::PUBLIC_KEY_BYTES, 97);
assert_eq!(P384::CIPHERTEXT_BYTES, 97);
assert_eq!(P384::SECRET_KEY_BYTES, 48);
assert_eq!(P384MlKem1024::PUBLIC_KEY_BYTES, 97 + 1568);
assert_eq!(P384MlKem1024::CIPHERTEXT_BYTES, 97 + 1568);
assert_eq!(P384MlKem1024::SECRET_KEY_BYTES, 48 + 64);
assert_eq!(DefaultKem::CIPHERTEXT_BYTES, P384MlKem1024::CIPHERTEXT_BYTES);
```

- [ ] **Step 2: Run the test to check it fails.** Run `cargo test -p pqcrypto sizes_match`. Expected: the `DefaultKem` assertion fails (1568 != 1665).

- [ ] **Step 3: Set `DefaultKem = P384MlKem1024`** and update the doc comment on the alias.

- [ ] **Step 4: Verify the whole workspace.**
  - Run `cargo test --workspace`. Expected: everything passes, including the existing `default_schemes_round_trip`, `keypair_serde_round_trip` and `tampered_message_is_rejected` in `asym/pair.rs`, which now run over the hybrid.
  - Run `cargo clippy --workspace --all-targets`. Expected: no warnings.
  - Run `git diff --stat -- crates/api crates/tui crates/contracts`. Expected: empty.

- [ ] **Step 5: Leave the changes uncommitted.** Report to the owner what is ready to commit.
