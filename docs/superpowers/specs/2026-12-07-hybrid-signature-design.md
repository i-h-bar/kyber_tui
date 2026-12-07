# Hybrid (composite) signatures: ML-DSA-87 + ECDSA P-384

Spec 2 of 4. Related: [hybrid KEM](2026-12-07-hybrid-kem-design.md),
[server identity](2026-12-07-server-identity-design.md),
[request freshness](2026-12-07-request-freshness-design.md). Spec 3 depends on this one: its server
identity key reuses the composite construction defined here.

## Intent

Every `EncryptedMessage` is signed with the sender's per-session ML-DSA-87 key (hedged, under the
context `MESSAGE_SIGNATURE_CONTEXT`). The signature covers
`kem_ciphertext || nonce || aes_ciphertext`. It proves the message came from this session's peer.
ML-DSA is lattice-based, like ML-KEM, and young. As with the KEM, a composite signature means a
forger has to break *both* schemes.

These signatures happen on every message (two per request), so the per-session composite must
stay cheap. The slow, conservative, different-maths scheme (SLH-DSA) is **not** used here. It
belongs on the long-term server identity key in spec 3, where it signs once per handshake.

## Goals

- `DefaultDsa` becomes a composite of ML-DSA-87 and ECDSA P-384. A signature verifies only if
  **both** component signatures verify.
- A generic composite construction over `Dsa` components that spec 3 can reuse to build
  ML-DSA-87 + SLH-DSA-SHA2-256f (+ ECDSA P-384).
- Context strings keep working: a signature made under one context never verifies under another,
  for the composite as a whole and for each component.
- No caller changes in `api`, `tui` or `contracts`.

## Non-goals

- SLH-DSA in the per-session signature (spec 3).
- Interoperability with the IETF LAMPS composite-signature drafts, X.509 or PKCS#8 formats. This
  is a closed system. Following the drafts' construction is encouraged but not required.
- Backwards compatibility with today's wire format.

## Anti-goals

- **"Either" verification.** Accepting when one component verifies defeats the purpose. It must
  be AND.
- **Stripping attacks:** a component signature lifted out of a composite must not verify as a
  standalone signature (or in another composite) over the same message. Domain-separate the
  composite.
- Losing the context string for ECDSA. ECDSA has no native context, so the composite must carry
  it.
- Deterministic-only signing. Both components must use fresh randomness (hedged), matching the
  hedged ML-DSA decision.
- Any panic on malformed input.

## Constraints

- Pure-Rust, maintained crates: RustCrypto `p384` 0.14 (feature `ecdsa`) next to the existing
  `ml-dsa` 0.1.
- ECDSA over P-384 uses SHA-384 (CNSA).
- The clippy `pedantic` setup stays warning-free.
- Randomness comes from `getrandom` `SysRng`.

## Approaches considered

1. **ML-DSA-87 alone (today).** Fastest, but it has a single point of failure in a young scheme.
2. **ML-DSA-87 + ECDSA P-384 composite.** **Chosen**: about +1.5 ms per handshake, and about 0.1
   KB per signature, for classical insurance.
3. **ML-DSA-87 + SLH-DSA-SHA2-256f composite per message.** Different maths, but about 32 ms per
   signature and about 50 KB per signature, on every message. Rejected for the per-session key,
   and used in spec 3 instead.
4. **Ed25519 or Ed448 as the classical part.** Ed25519 has the same 256-bit-curve concern as
   X25519, and Ed448 isn't on the NSA list. P-384 matches the KEM choice.

## Design decisions (owner-agreed)

- Per-session signature = ML-DSA-87 + ECDSA P-384, both hedged.
- The composite is generic, so spec 3 can reuse it with SLH-DSA.
- `DefaultDsa` points at the composite.

## Design detail

### ECDSA P-384 as a `Dsa`

- Keys: secret = 48-byte scalar, public = SEC1 uncompressed (97 bytes). Validate on decode.
- Signatures: **fixed-size `r || s` encoding (96 bytes)**, not DER, so the composite can split
  signatures by length.
- Signing: hedged. Use RFC 6979 with added randomness, e.g. `p384`'s `RandomizedSigner` /
  `sign_with_rng`.
- **Low-s normalisation:** ECDSA signatures are malleable (`s` vs `n - s`). Nothing in the app
  uses a signature as an identifier today. **My call:** normalise to low-s when signing and
  reject high-s when verifying, so signatures are unique.
- Context: `Dsa::sign` and `Dsa::verify` take a `context`. For standalone ECDSA, prepend an
  unambiguous encoding of the context to the signed message
  (e.g. `len(ctx) as u8 || ctx || message`), and enforce `MAX_CONTEXT_BYTES = 255`.

### The composite

`Composite<A: Dsa, B: Dsa>` implements `Dsa`:

- Public key = `pk_A || pk_B`, secret key = `sk_A || sk_B`, signature = `sig_A || sig_B`. All
  are fixed length, and the constants are the sums.
- **Domain separation:** both components sign the same composite message
  `M' = label || len(ctx) || ctx || message`, where `label` is a fixed composite identifier
  (e.g. `b"kyber_tui/composite-sig/v1"`, or one per component pair). This is what defeats
  stripping: a component signature over `M'` doesn't verify over a plain `message`.
  - **My call:** ML-DSA still receives the caller's context natively too, as defence in depth.
  - **Builder's call:** whether to pre-hash `message` (e.g. SHA-512) inside `M'`, as the IETF
    drafts do. It's useful once SLH-DSA is a component, since SLH-DSA cost grows with message
    size.
- `verify` splits the signature, verifies **both** components, and only returns `Ok(())` if both
  pass. It should be constant-shape: verify both even if the first fails, so timing doesn't
  reveal which component failed.
- `MAX_CONTEXT_BYTES` = the composite's own limit (255).
- It must nest or compose to three components for spec 3
  (ML-DSA-87 + SLH-DSA-SHA2-256f + ECDSA P-384).

### Zeroization

Enable `p384` zeroize support, and zeroize serialized secret keys.

## Testing

- Round trip through `KeyPair::encrypt_raw` / `decrypt_raw` with the new `DefaultDsa`.
- **AND semantics:** corrupting only the ML-DSA half, or only the ECDSA half, makes verification
  fail.
- **Anti-stripping:** a component signature extracted from a composite doesn't verify as a
  standalone component signature over the original message and context.
- Context separation (as in the existing `context_separates_signatures` test) for the composite
  and for standalone ECDSA.
- Hedged: two signatures over the same message differ, and both verify.
- High-s ECDSA signatures are rejected. Malformed lengths give an error, not a panic.
- Size constants: ECDSA P-384 pk 97, sig 96. The composite sizes equal the sums.

## Performance budget

Measured on the dev machine (Ryzen 9 5900X):

- ECDSA P-384: keygen 0.21 ms, sign 0.23 ms, verify 0.88 ms. That's about **+1.5 ms per
  handshake**.
- Per message (two per request): about +0.23 ms to sign and +0.88 ms to verify.
- Signature size grows from 4627 to about 4723 bytes.

## Left to the builder

- Whether to pre-hash in `M'`.
- Nesting vs. N-ary composite.
- Names (suggested: `scheme::EcdsaP384`, `scheme::Composite`, alias
  `MlDsa87EcdsaP384 = Composite<MlDsa87, EcdsaP384>`).
