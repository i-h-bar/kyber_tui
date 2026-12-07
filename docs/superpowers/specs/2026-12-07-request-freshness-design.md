# Request freshness and binding (and removing the session token)

Spec 4 of 4. Independent of [hybrid KEM](2026-12-07-hybrid-kem-design.md) and
[hybrid signatures](2026-12-07-hybrid-signature-design.md). It touches the same handshake as
[server identity](2026-12-07-server-identity-design.md), so see "Interaction with spec 3". It can
be built before or after spec 3.

## Intent

After the handshake, each request carries a `body` that the client encrypts and signs with its
per-session key, plus a static `token`. Nothing marks a request as already processed, so anyone
who captures a request can **replay it byte for byte**, and the server will run it again. A
replayed `/add` repeats its side effect. Responses aren't tied to their request either, so an
attacker can feed the client an **old response**, such as a stale password from `/get`. The
replay window is currently bounded only by the session lifetime.

Separately, the `token` (`PreAuthToken` / `AuthToken`) duplicates state the server already holds
in its Redis session (session ID, user ID, expiry). It costs about 6.3 KB each way per request,
plus a decrypt and a verify. And it isn't what authenticates the request: **the body signature
is**. This spec makes every request one-time-use and tied to its endpoint, ties every response to
its request, and removes the token.

## Goals

- **Replay of any request is rejected**, with the session left intact. Rejections are logged as
  security events.
- **Dropped and reordered requests are detected.** The counter must be exactly `last + 1`.
- A request captured for one endpoint can't be used on another.
- The client rejects any response that isn't the reply to the request it just sent.
- `PreAuthToken`, `AuthToken`, the `token` fields and `Session.token_key` are removed. The
  server's session record becomes the only source of session state.
- **Route handlers can't skip verification**: they only ever receive a payload that has passed
  every check.

## Non-goals

- Changing session lifetime. Today the session expires 30 s after the handshake, and the Redis
  TTL is 60 s. Neither is extended at `/auth`. That's worth revisiting separately.
- Automatic re-authentication after a session ends, which would mean the TUI keeping the
  password. The client reports a distinct error, and the TUI decides what to do.
- Parallel or out-of-order requests within a session. The TUI is sequential, so a sliding window
  isn't needed.
- Backwards compatibility. The app isn't deployed.

## Anti-goals

- **Any outsider being able to end a session.** That includes replaying the client's own
  validly signed traffic. A replay is genuinely signed, so killing the session on a replay would
  let anyone who can capture traffic deny service at will. Rejected requests of every kind (bad
  signature, replay, gap, wrong route) **never touch the counter or the session**.
- A check-then-update race that lets two copies of the same request both pass.
- A route that can run without going through the shared verification.
- The client retrying a request with the same counter after a network failure. If the original
  did arrive, the retry is a replay and gets rejected, leaving the client unsure whether its
  request ran. The client re-handshakes instead.

## Approaches considered

1. **Random per-request nonce, with the server remembering all seen nonces.** It catches exact
   replays, but the server has to store every nonce for the session, and it can't detect dropped
   or reordered requests. Unpredictability adds nothing, because the value sits inside a signed,
   encrypted body that attackers can't forge or read. Rejected.
2. **Counter, rejecting anything that's `<= last`.** One number of state, and it catches replays
   and reordering, but not drops.
3. **Strict counter (`== last + 1`) that kills the session on any mismatch.** It was briefly
   chosen, then rejected by the owner: replayed requests are validly signed, so anyone able to
   capture traffic could kill other people's sessions (a denial-of-service lever). Killing adds
   no protection, because a rejected replay achieves nothing anyway.
4. **Strict counter (`== last + 1`) that rejects on mismatch and logs a security event.**
   **Chosen.** It catches replays, reordering and gaps, with one number of state, and gives
   attackers no way to end sessions.
5. **Keep the token as redundancy.** Rejected: about 12 KB per round trip, and it protects
   nothing the body signature doesn't.

## Design decisions (owner-agreed)

- Strict `last + 1` counter. A mismatch is **rejected, not punished**: the session and counter
  are untouched, and a security event is logged.
- The route is part of the signed request, and responses are tied to their request.
- Remove the token. Authentication = a session lookup plus the body signature.
- Verification happens in a shared layer that routes can't bypass.

## Design detail

### Wire format

```
GenericRequest {
    session_id: Uuid,             // plaintext: selects the session to load
    body: EncryptedMessage,       // client → server, signed with the client's session key
}
// plaintext inside `body`:
RequestEnvelope {
    counter: u64,                 // exactly last_counter + 1
    route: Route,                 // enum: New | Auth | Add | Get | ... (not a free-form string)
    payload: <route request>,     // AuthRequest, NewCredential, GetCredentialRequest, ...
}

GenericResponse {
    body: EncryptedMessage,       // server → client, signed with the server's session key
}
// plaintext inside `body`:
ResponseEnvelope {
    counter: u64,                 // echoes the request's counter
    route: Route,                 // echoes the request's route
    result: Ok(<route response>) | Err(ErrorCode),
}
```

The envelopes need an unambiguous byte encoding inside the signed message, using the crate's
`TryToBytes` / `TryFromBytes`. The builder chooses the encoding.

### Server: verification layer

A shared Axum extractor (e.g. `Verified<T>`) is the **only** way a handler gets a request
payload. In order, it:

1. **Loads** the session by `session_id`. If it's missing or expired, reject (HTTP 401) with no
   further action.
2. **Decrypts and verifies the signature** with `session.client_public_key`. On failure, reject
   (HTTP 400/401) **without touching the counter or the session** (see anti-goals).
3. **Parses `counter` and `route`** from the envelope (before the payload).
   - A validly signed body whose envelope won't parse (unknown route, truncated) is rejected with
     a plain HTTP error, **leaving the counter and session unchanged**. **My call:** only the key
     holder can produce one, so it's a client bug, not an attack.
   - **Checks the route:** `route` must equal the endpoint the request arrived on.
4. **Atomically checks and advances the counter:** if `counter == last_counter + 1`, set
   `last_counter = counter`; otherwise the check fails. This must be atomic in Redis. The builder
   chooses how: e.g. a separate `session:{id}:counter` key updated by a Lua compare-and-set
   script, or `WATCH`/`MULTI`. The current `save_session` (a full JSON overwrite) isn't safe for
   this.
5. **On a counter mismatch** (repeat, going backwards, or a gap) **or a route mismatch** from
   step 3: reject with a plain HTTP 4xx (no envelope), **leaving the session and counter
   unchanged**. Log a security warning (session ID, expected counter, received counter, route).
   **Rate-limit these log entries** per session, so a replay flood can't fill the logs. The route
   check comes before the counter is advanced, so a wrong-route request never consumes a
   counter.
6. **Parses the payload** as the route's request type. A failure here comes after the counter was
   consumed, so it returns an `Err` envelope.
7. **Checks authorisation:**
   - Routes that need a logged-in user (`/add`, `/get`) require `session.user_id.is_some()`.
   - **My call:** pre-auth routes (`/new`, `/auth`) require `session.user_id.is_none()`, so a
     second `/auth` on a logged-in session is rejected.
   - These failures come after the counter was consumed, so they return an `Err` envelope.
8. Hands the handler the session and the typed payload.

**An expired session must stay gone.** Today `save_session` is a plain `SET ... EX 60`, which
would recreate a session whose TTL ran out while a request was in flight (e.g. `/auth` saving
`user_id` just after expiry).

- Keep the counter in its own key, with the same TTL as the session.
- Make every session write after the handshake **update-only** (`SET ... XX`, or inside the same
  Lua script), so it fails if the session is gone.
- The handshake is the only operation that creates a session.

Make `GenericRequest`'s raw body inaccessible to handlers (e.g. private fields, and decryption
only through the extractor), so new routes can't skip this by accident.

The counter is consumed once step 4 succeeds, **even if the handler later fails**. For example,
a wrong password at `/auth` still uses up that counter.

### Server: responses

- Once a request has passed step 4, **every** outcome, success or domain error (wrong password,
  not found, unauthorised, ...), returns a `GenericResponse` whose envelope echoes `counter` and
  `route`, with `result` set accordingly. That's how the client knows the counter was consumed.
- **Envelopes are always sent with HTTP 200**, whether `result` is `Ok` or `Err`. The client's
  `post()` calls `error_for_status()`, so a non-2xx envelope would never be read.
- Failures before step 4 (unknown or expired session, bad signature, unparseable envelope, counter or route mismatch)
  return a plain HTTP 4xx with no envelope.
- **Builder's call:** the `ErrorCode` set. It's mapped from `DomainError`, and must not leak
  internal details.

### Handshake

- The handshake response's `token: PreAuthToken` becomes an encrypted
  **`SessionGrant { session_id, expiry_s }`** sent to the client (the same purpose, renamed,
  and no longer echoed on later requests).
- The server initialises `last_counter = 0`. The first request after the handshake carries
  counter `1`.
- `Session.token_key`, `PreAuthToken`, `AuthToken`, `check_pre_auth_token` and
  `check_auth_token` are deleted, and so are `KeyPair::encrypt_with_secret` /
  `decrypt_with_secret` if nothing else uses them.
- `/auth` no longer issues a token. It sets `session.user_id` (as now) and returns
  `AuthResponse` inside the envelope.

### Client (`tui/src/api/`)

- `ApiSession` gains a `next_counter: u64` starting at `1`, and loses
  `encrypted_pre_auth_token`, `encrypted_auth_token` and `auth_token`.
- Each request: build the `RequestEnvelope` with `next_counter` and the route, encrypt and sign
  it, and send it.
- On receiving a `GenericResponse`: decrypt and verify it with the server's key, check that
  `counter` and `route` match the request just sent, then increment `next_counter`, whether
  `result` is `Ok` or `Err`.
- **On anything else** (transport error, timeout, plain HTTP error, a response that fails
  verification, or a counter/route mismatch): **mark the session dead** and return a distinct
  `ApiError::SessionEnded`. **Never resend with the same counter.** Continuing means a new
  handshake (and `/auth` again), and the caller decides whether to do that.
  - This is the client ending its own session. The server never ends sessions on a mismatch.
  - If a request goes missing in transit, the server simply rejects the client's next request
    as a gap. The client then sees a plain error and re-handshakes.

### Interaction with spec 3

Spec 3's handshake transcript signs "encrypted token bytes". With this spec, that field is the
encrypted `SessionGrant`. Whichever spec is built second updates the transcript definition to
match.

## Testing

- **Replay doesn't end the session:** the same captured request sent twice. The second is
  rejected, **and the legitimate client's next request (counter + 1) still succeeds**.
- **Reorder / gap:** counter `n` arriving after `n + 1`, or `n + 2` arriving after `n`, is
  rejected, with the session and counter unchanged.
- **Wrong route:** a validly signed `/get` request posted to `/add` is rejected without consuming
  the counter, and the same request posted to `/get` then succeeds.
- **Garbage body:** a garbage or wrongly signed body with a valid `session_id` is rejected, and
  the session stays alive, with its counter unchanged.
- **Log rate-limiting:** a flood of replays produces a bounded number of security log entries.
- **Concurrency:** two identical requests fired at the same time, where exactly one succeeds (it
  exercises the atomic check-and-set in Redis).
- **Domain error consumes the counter:** a wrong password at `/auth` returns an envelope with
  `Err`, and the next request with `counter + 1` succeeds.
- **Response binding (client):**
  - The client rejects a response whose counter or route doesn't match, and ends the session.
  - The client rejects a replayed earlier response.
- **Authorisation:**
  - `/add` and `/get` before `/auth` are rejected, as are `/auth` and `/new` after login.
  - These requests passed step 4, so each comes back as an `Err` envelope with HTTP 200.
- **No resurrection:** a session that expires while `/auth` is in flight stays gone, because the
  update-only write fails.
- **Unparseable but signed envelope:** rejected with a plain 4xx, leaving the counter and session
  unchanged.
- **Test setup (my call):** the repo has no tests yet. Unit-test the extractor's logic with an
  in-memory `Cache`. Run the Redis tests (concurrency, atomicity, resurrection) as integration
  tests that only run when a `REDIS_URL` is set.
- **No token remains:** `GenericRequest` and `GenericResponse` have no token field, and
  `Session` has no `token_key`.

## Performance

- Removing the token saves about 6.3 KB per request and per response (more once specs 1 and 2
  enlarge `EncryptedMessage`), plus one decrypt and one signature verify on each side.
- It adds one atomic Redis operation per request.

## Left to the builder

- The envelope byte encoding and the `Route` / `ErrorCode` enums.
- The Redis atomicity mechanism.
- The extractor's shape and how handlers declare whether they need a logged-in user.
- HTTP status codes for the pre-verification failures (as long as they reveal nothing about the
  reason beyond "rejected").
