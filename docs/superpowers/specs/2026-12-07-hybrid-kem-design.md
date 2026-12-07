# Hybrid KEM: P-384 + ML-KEM-1024 (extensible to HQC-256)

Spec 1 of 4. Related: [hybrid signatures](2026-12-07-hybrid-signature-design.md),
[server identity](2026-12-07-server-identity-design.md),
[request freshness](2026-12-07-request-freshness-design.md). This spec is independent of the other three.

## Intent

Every `EncryptedMessage` currently gets its AES-256 key from ML-KEM-1024 alone. ML-KEM was
standardised in 2024, and young post-quantum schemes have failed before: SIKE and Rainbow were
broken classically in 2022, and KyberSlash showed timing leaks in many Kyber implementations in
2024. A hybrid derives the key from more than one KEM, so an attacker must break *all* of them.

The classical part is **P-384**, not X25519. The December 2026 NSA advisory and the commentary
around it suggest that 256-bit elliptic curves (P-256 and Curve25519) may be weaker than thought.
P-384 is the NSA's named classical fallback, and the owner wants to err on the side of caution.
The design must also allow a third, code-based post-quantum KEM (**HQC-256**) to be added later,
for protection against a *quantum* attack on lattices, which no classical KEM can provide.

Speed matters: every handshake generates fresh keys, and every request encrypts two messages
(`body` and `token` in `contracts::GenericRequest`).

## Goals

- `DefaultKem` becomes a hybrid of P-384 and ML-KEM-1024, and the derived key is secure if
  **either** component is secure.
- A generic hybrid construction, so that adding HQC-256 later means one new `Kem` impl and a
  change to the `DefaultKem` alias, with no redesign and no caller changes.
- No changes needed in `api`, `tui` or `contracts`, beyond any that follow automatically from
  type aliases.
- Secret material is zeroized once it's no longer needed.

## Non-goals

- Adding HQC-256 now. The `hqc-kem` crate (RustCrypto) is only at `0.1.0-rc.0`. Add it when it
  reaches a stable release.
- Backwards compatibility with today's wire format. The app isn't deployed anywhere, so breaking
  formats is fine.
- Optimising the byte encoding on the wire (see the
  [server identity spec](2026-12-07-server-identity-design.md)).

## Anti-goals (failure even if it "works")

- A combiner that just concatenates or XORs the shared secrets without binding the ciphertexts
  and public keys. That can lose the "secure if either is secure" property.
- Truncating or pre-hashing a component's shared secret in a way that discards entropy before
  combining.
- Accepting an invalid P-384 public key (off-curve or the identity point). That opens
  invalid-curve attacks.
- Any panic on malformed input from the network.

## Constraints

- Pure-Rust, maintained crates only. Use RustCrypto's `p384` 0.14 (stable, features `ecdh`) next
  to the existing `ml-kem` 0.3. PQClean-based `pqcrypto-*` crates are out (RUSTSEC-2026-0161).
- Hashing stays within CNSA 2.0 choices (SHA-384/SHA-512) or SHA-3.
- The crate's clippy setup (`pedantic` = warn) must stay warning-free.
- Randomness comes from the OS RNG (`getrandom` `SysRng`), as elsewhere in the crate.

## Approaches considered

1. **ML-KEM-1024 + X25519** (like X-Wing / TLS `X25519MLKEM768`). This is the most common
   hybrid, but it's rejected because Curve25519 falls under the same 256-bit-curve suspicion as
   P-256.
2. **ML-KEM-1024 + X448.** About 224-bit security and a transparent curve design, but the `x448`
   crate is pre-release only (`0.14.0-pre.12`) and X448 isn't on the NSA list. Rejected for now.
   The trait design allows it to be added later.
3. **ML-KEM-1024 + P-384** (matches IETF TLS `SecP384r1MLKEM1024`). **Chosen**: stable crate, the
   NSA's named fallback, and RustCrypto validates points on decode.
4. **ML-KEM-1024 + HQC-256 (+ P-384).** Adds different maths. Deferred until `hqc-kem` is stable.
   This spec makes adding it a small change.

Rejected as a second PQ component: Classic McEliece (public keys of about 1 MB on every
handshake) and FrodoKEM (still lattice-based).

## Design decisions (owner-agreed)

- Components: **P-384 ECDH** and **ML-KEM-1024** now. **HQC-256** joins later as a third
  component.
- The hybrid is a generic construction over component `Kem`s, not a hard-coded pair.
- `DefaultKem` points at the hybrid, so `KeyPair`, `Public` and `EncryptedMessage` pick it up
  through their default type parameters.

## Design detail

### P-384 as a KEM

ECDH isn't a KEM by itself. Wrap it as a DH-based KEM in the style of RFC 9180 §4.1 (DHKEM):

- `keypair`: random P-384 secret scalar, plus its public key.
- `encapsulate(pk_R)`: generate an ephemeral key pair, compute `dh = ECDH(sk_E, pk_R)`, and set
  the ciphertext to `enc = pk_E`. The component's shared secret is derived from
  `dh || enc || pk_R`, so it's bound to both public keys and the ephemeral key.
- `decapsulate(enc, sk_R)`: decode `enc` (validating it), compute `ECDH(sk_R, enc)`, and derive
  the same value.
- Encode public keys and `enc` as **SEC1 uncompressed** (97 bytes, fixed length), and secret keys
  as the 48-byte scalar.

The builder may implement RFC 9180 DHKEM(P-384, HKDF-SHA384) exactly, and test against published
vectors where they exist. Either way, the derivation must bind `enc` and `pk_R`.

### The combiner

`Hybrid<A: Kem, B: Kem>` implements `Kem`:

- Public key = `pk_A || pk_B`, ciphertext = `ct_A || ct_B`, secret key = `sk_A || sk_B`. All
  components are fixed-length, so splitting is unambiguous. The size constants are the sums.
- `encapsulate`: encapsulate to each component, then compute
  `KDF(label, ss_A, ss_B, ct_A, ct_B, pk_A, pk_B)`, giving the 32-byte `SharedSecret`.
- The KDF must include **every** component's shared secret, ciphertext and public key, plus a
  fixed domain-separation label (e.g. `b"kyber_tui/hybrid-kem/v1"`). Length-prefix the inputs or
  use fixed lengths, so the encoding is unambiguous.
- **My call:** HKDF-SHA-384 (extract with the label as salt, expand to 32 bytes), to stay within
  CNSA's SHA-384. SHA3-256, as X-Wing uses, would also be acceptable.

**Adding HQC later:** `Hybrid<Hybrid<P384, MlKem1024>, Hqc256>` (nesting) or a three-way variant.
That's the builder's choice, as long as callers don't change and every secret, ciphertext and
public key still reaches a KDF.

### Trait changes

`Kem::encapsulate` and `Kem::decapsulate` currently return a fixed 32-byte `SharedSecret`.
Components need to hand their **full** shared secrets to the combiner (P-384 ECDH yields 48 bytes
of input material). Options, left to the builder:

- Each component returns its own secret type (e.g. an associated type or a zeroizing `Vec<u8>`),
  and only the outermost KEM yields the 32-byte AES key; or
- Each component derives a full-entropy 32-byte secret internally (as DHKEM does), and the
  combiner works on those.

Either is fine if no entropy is lost before combining, and the value `KeyPair` uses stays a
32-byte AES-256 key.

### Zeroization

Enable `p384`'s zeroize support. Wrap intermediate shared secrets and any serialized secret keys
in `zeroize::Zeroizing`. The combiner's KDF inputs must not outlive the call.

## Testing

- Round trip: encapsulate and decapsulate with `Hybrid<P384, MlKem1024>`, and through
  `KeyPair::encrypt_raw` / `decrypt_raw`.
- **Either-component-binding:**
  - Changing either component's ciphertext changes the derived key, so decryption fails.
  - Changing either component's public key changes the derived key.
- Invalid P-384 public keys (off-curve, identity, wrong length) are rejected with an error, not
  a panic.
- Size constants: P-384 pk/ct = 97 bytes, and the hybrid sizes equal the component sums. Extend
  the existing `sizes_match_fips` test.
- Existing tests keep passing.

## Performance budget

Measured on the dev machine (Ryzen 9 5900X): adding P-384 costs about **+2.2 ms of CPU per
handshake**. Each side does a 0.21 ms keygen, encapsulation is about 1.0 ms, and decapsulation is
about 0.81 ms. That's on top of about 2.9 ms today. HQC-256 would later add about 5.6 ms.
Benchmark: `/tmp/claude-1000/s/104701373803/scratchpad/pqbench` (scratch, may be cleared).

## Left to the builder

- Exact P-384 KEM derivation (strict RFC 9180 DHKEM or an equivalent binding construction).
- How shared secrets flow through the trait (see Trait changes).
- Nesting vs. N-ary hybrid for the future HQC slot.
- Type and module names (suggested: `scheme::P384`, `scheme::Hybrid`, alias
  `P384MlKem1024 = Hybrid<P384, MlKem1024>`).
