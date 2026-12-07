# Server identity: pinned post-quantum root key with online signing keys

Spec 3 of 4. **Depends on [hybrid signatures](2026-12-07-hybrid-signature-design.md)** (the
composite `Dsa`). It's compatible with, but independent of, the
[hybrid KEM](2026-12-07-hybrid-kem-design.md).

## Intent

Today the handshake has **no server authentication**. Both sides generate fresh key pairs per
handshake (`api/src/domain/routes/handshake.rs`, `tui/src/api/mod.rs` `ApiSession::handshake`),
and the client trusts whatever server public key comes back. A man-in-the-middle can substitute
keys in both directions, and every signature still verifies, because the signatures only prove
"same peer as earlier in this handshake".

This spec gives the server a long-term identity that the client verifies on every handshake. The
owner controls both client and server, so no third-party CA is needed. The client ships with the
**root public key pinned**. Public CAs (Let's Encrypt etc.) would tie the app's authentication to
classical ECDSA/RSA, the very thing the owner is trying not to rely on.

## Goals

- The client accepts a handshake only if it's signed by a server key that the pinned root key
  has endorsed.
- The root key stays **offline**. Compromising the server exposes only a short-lived online key,
  which can be rotated **without a client update**.
- A stolen online key stops working **as soon as a client has seen the replacement**, and for every
  other client within at most 7 days (see Compromise recovery).
- Identity signatures use the most conservative scheme available, **SLH-DSA (hash-based)**,
  combined with ML-DSA-87 and ECDSA P-384, so forging one means breaking three different
  families of maths.
- A handshake response can't be replayed or spliced into another session.

## Non-goals

- Client or user authentication at the handshake. Users authenticate later with a password
  (`/auth`).
- X.509, a public CA, OCSP or CRL infrastructure.
- Hardware security modules (HSMs). File-based keys with strict permissions are acceptable for
  now.
- Supporting self-hosted servers run by end users. The owner runs a single service (decided).
- Root-signed revocation lists, OCSP or other online revocation checks.
- Implementing TLS inside the app. TLS is a **deployment** requirement, terminated by a reverse
  proxy.

## Anti-goals

- **Any way for a production client to skip or soften verification.** That includes a runtime
  flag, an environment variable that swaps the pinned key, or "warn and continue". Development
  overrides must be compile-time only and off in release builds.
- The root secret key ever living on the API server.
- An expired or not-yet-valid online-key certificate being accepted.
- A certificate with a serial number lower than one the client has already accepted being
  accepted.
- Unbounded CPU per unauthenticated request. SLH-DSA signing costs about 32 ms of server CPU per
  handshake, so it must be rate limited.

## Constraints

- Builds on spec 2's composite `Dsa` and context strings (`MAX_CONTEXT_BYTES` = 255).
- Crates: RustCrypto `slh-dsa` 0.2 (stable) next to `ml-dsa` and `p384`.
- The client currently hard-codes `http://localhost:3000` in five places (`tui/src/api/*.rs`).
- Handshake JSON currently encodes byte arrays as JSON arrays of numbers, about 3–4× their raw
  size.

## Approaches considered

1. **Public CA via TLS.** Authenticates the domain, but uses classical signatures and needs a
   public domain. Rejected as the app's authentication. It's kept as transport-level defence in
   depth (see Deployment).
2. **Trust on first use (SSH-style).** No distribution step, but the first connection is
   unprotected. It suits self-hosting. Rejected given a single operated service.
3. **A pinned key, signing every handshake directly.** Simplest, but the root key has to live on
   the server, and rotation needs a client update.
4. **A pinned offline root that endorses short-lived online keys.** **Chosen**: the root never
   touches the server, and rotation and compromise recovery need no client release.

## Design decisions (owner-agreed)

- **One service, run by the owner.** This is the basis for pinning a single root key.
- Do it ourselves: pinned key in the client, root/online hierarchy, no third-party CA.
- **Compromise recovery = 7-day certificates + a client-side serial ratchet** (option (c) below).
  Other options considered:
  - (a) Accept a 30-day exposure window. Rejected: too long for a password manager.
  - (b) Short certificates alone. Rejected: protects only by expiry, so every client stays exposed
    until the stolen certificate runs out.
  - (d) Root-signed revocation notices. Rejected: CRL-style machinery, which is out of scope.
- SLH-DSA belongs on the identity keys, not on per-message signatures.
- TLS in production as well, for defence in depth.

## Design detail

### Keys

| Key | Scheme | Where it lives | Signs |
|---|---|---|---|
| **Root** | Composite ML-DSA-87 + **SLH-DSA-SHA2-256s** + ECDSA P-384 | Offline (owner's machine or secure storage) | Online-key certificates, rarely |
| **Online** | Composite ML-DSA-87 + **SLH-DSA-SHA2-256f** + ECDSA P-384 | API server, file with `0600` permissions | Every handshake |

**My call:** use the slow, small `256s` for the root (it signs rarely: 353 ms sign, 29.8 KB
signature), and the fast `256f` for the online key (32 ms sign, 49.9 KB signature). Including
ECDSA P-384 in the identity composites is also my call. It costs about 1 ms and keeps them
consistent with spec 2.

**What's pinned vs. what rotates:**

- Only the **root** public key is embedded in clients. It doesn't rotate; replacing it is a
  deliberate event that needs new client builds.
- The **online** key rotates weekly. Clients never need it in advance, because each handshake
  carries the current certificate, which the client checks against the pinned root.
- The online key rotates because it lives on the internet-facing server, the place a key is most
  likely to be stolen. Expiry plus the serial ratchet bound how long a stolen online key stays
  useful.
- Pinning the server's key directly would make a theft valid until every user installs a new
  build.

### Online-key certificate

A minimal, versioned, in-house structure, signed by the root under the context
`b"kyber_tui/online-key-cert/v1"`:

```
version: u8            (= 1)
serial: u64
online_public_key: bytes
not_before: u64        (unix seconds)
not_after: u64         (unix seconds)
```

- Validity: **7 days** (owner-decided), the `keytool` default. Re-issue about every 5 days so
  that certificates overlap. Each issuance uses a **new online key pair**.
- **Serials strictly increase.** `keytool` keeps the last issued serial next to the root key
  (e.g. `root.serial`) and refuses to issue a serial that isn't greater.
- The signed bytes need a canonical encoding: fixed-order, length-prefixed binary, **not**
  JSON. Serde field order or whitespace must never affect what's signed.

### Handshake

The client sends `HandshakeRequest { pub_key }` as today. The server responds with:

```
HandshakeResponse {
    public_key,            // server ephemeral session public key (as today)
    token,                 // EncryptedMessage (as today; becomes `SessionGrant` under spec 4)
    online_cert,           // the certificate above, with the root signature
    handshake_signature,   // online key's signature over the transcript
}
```

The online key signs the transcript under the context `b"kyber_tui/handshake/v1"`:

```
transcript = H( client ephemeral public key (from the request)
             || server ephemeral public key
             || encrypted token bytes (the encrypted `SessionGrant` once spec 4 lands)
             || online_cert bytes )
```

- The client's ephemeral public key is fresh every handshake, so the transcript is unique. A
  recorded response can't be replayed to another client or session, and no separate nonce is
  needed.
- `H` = SHA-512 (CNSA), with each field length-prefixed.

**Client verification order:**

1. Verify the root signature on `online_cert` with the **pinned** root public key.
2. Check `not_before - skew <= now <= not_after + skew`, where **my call** is a skew of 5 minutes.
3. Check `serial >= highest_seen_serial` (see Compromise recovery).
4. Verify `handshake_signature` over the reconstructed transcript with `online_public_key`.
5. Only then trust `public_key` and decrypt `token`.
6. After the whole handshake succeeds, if `serial > highest_seen_serial`, store the new
   value.

Any failure aborts the handshake with a distinct `ApiError` variant (e.g. `ServerIdentity`), and
the client never falls back.

From then on, session messages keep using the per-session ephemeral keys (spec 2). Their trust
comes from the authenticated handshake.

### Compromise recovery (serial ratchet)

The client remembers the highest certificate serial it has accepted, and rejects any certificate
with a lower serial. Once you've issued a replacement certificate, any client that connects to
the real server ratchets past the stolen certificate, and that certificate stops working for that
client immediately. A client that hasn't connected since the compromise stays exposed until the
stolen certificate expires, at most 7 days.

- **Storage:** one integer, stored per pinned root (key it by the root fingerprint, so a future
  root rotation starts a fresh ratchet), in the client's local state directory (e.g. XDG
  `$XDG_STATE_HOME/kyber_tui/`). The builder chooses the exact location and format. Write it
  atomically (temp file + rename).
- **Only ratchet after a fully verified handshake** (step 6 above). Never ratchet on a
  certificate alone.
- **Missing file** = no serial seen yet (treat as 0). This is the normal first run.
- **My call:** an unreadable or corrupt file is a hard error with a clear message. It's never
  silently reset, since a silent reset would quietly reopen the window.
- Equal serials are accepted, since the same certificate is used on every handshake until it's
  replaced.
- **Runbook:** on suspected compromise, issue a new certificate and key immediately, deploy them,
  and note that clients are protected from their next connection, and all clients within 7 days.

### Pinning in the client

- The root public key is embedded at build time from a file in the repo (e.g.
  `crates/tui/keys/root.pub`), via `include_bytes!`.
- **Dev builds:** a compile-time Cargo feature (e.g. `dev-root-key`) may embed a development root
  key instead. Release builds must not have it enabled. **Builder's call:** how to enforce that
  (e.g. `compile_error!` under `not(debug_assertions)`).
- Show the root key fingerprint (SHA-256 of the encoded public key, hex) in the TUI's
  about/debug view, so it can be checked by eye.

### Key tooling

A small CLI (new workspace binary, e.g. `crates/keytool`) with these commands:

- `root generate`: writes the root secret key (permissions `0600`) and root public key, and
  prints the fingerprint.
- `online issue --root <sk> --days 30`: generates an online key pair and signs its certificate,
  writing the online secret key and the certificate.
- `cert inspect <cert>`: prints the serial, validity window and fingerprints, and verifies
  against a given root public key.

### Server changes

- At startup, load the online secret key and certificate from configured paths, and **refuse to
  start** if the certificate is invalid, expired, or doesn't match the online key. Log a warning
  when it's within **2 days** of expiry.
- **Builder's call:** whether the server reloads a new key and certificate without a restart
  (e.g. on `SIGHUP`). Weekly rotation makes this worthwhile.
- Sign each handshake as described above.
- **Rate limit `/handshake` per client IP.** The builder chooses the mechanism (e.g. a `tower`
  layer). SLH-DSA-256f signing is about 32 ms of CPU, so without a limit a single client can pin
  cores.

### Wire size

Each handshake response gains the certificate (about 37 KB raw) and the handshake signature
(about 55 KB raw), so about 92 KB raw. With today's JSON-number-array encoding that becomes
roughly **300 KB per handshake**. **My call:** as part of this work, switch byte fields to
**base64** in JSON (the `base64` crate is already a dependency of `pqcrypto`, currently unused),
in `traits::serialize_bytes` / `deserialize_bytes`. That brings it to about 125 KB, and it also
shrinks every `EncryptedMessage`.

### Deployment (documentation, not code)

- Run the API behind a TLS-terminating reverse proxy. Make the client's base URL configurable,
  replacing the five hard-coded `http://localhost:3000` strings. Production must use `https://`.
  Dev builds may allow `http://`.
- Document the root key ceremony: generate offline, back up, never copy to the server. Also
  document the online-key rotation runbook.

## Testing

- **Unit:**
  - Certificate encode/decode round trip, and a canonical-encoding test (the same cert always
    gives the same signed bytes).
  - A certificate signed by a different root is rejected.
  - Expired and not-yet-valid certificates are rejected, with the skew handled at both edges.
  - A tampered transcript field (each one) is rejected.
  - A wrong online key is rejected.
- **Integration (api + tui):**
  - A real handshake succeeds with a valid chain.
  - A simulated man-in-the-middle (substituted server ephemeral key) fails.
  - A replayed response sent to a different client key fails.
- **Server startup:** refuses to start with an expired, mismatched or missing certificate or key.
- **Rate limit:** excess handshake requests are rejected.
- **Serial ratchet:**
  - A lower serial is rejected after a higher one has been accepted. An equal serial is
    accepted.
  - The ratchet doesn't advance on a handshake that fails after the certificate check.
  - A missing state file counts as 0. A corrupt one is an error.
  - `keytool` refuses to issue a non-increasing serial.

## Performance budget

Measured on the dev machine (Ryzen 9 5900X):

- Server: about +33 ms CPU per handshake (SLH-DSA-256f 31.9 ms + ML-DSA-87 1.1 ms + ECDSA
  0.23 ms).
- Client: about +3.5 ms (verifying two composite signatures, each ~0.8 ms SLH-DSA + 0.2 ms
  ML-DSA + 0.9 ms ECDSA).
- Root signing (353 ms) happens only when issuing certificates.

## Left to the builder

- Rate-limit mechanism and thresholds.
- Config mechanism for key and certificate paths, and for the base URL.
- How to enforce "dev root key never in release builds".
- `keytool` argument details and output formats.
- Location and format of the client's serial ratchet state.
- Whether the server hot-reloads keys and certificates.
