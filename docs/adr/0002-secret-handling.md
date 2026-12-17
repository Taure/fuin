# ADR 0002: Secret handling on a runtime that cannot wipe memory

Date: 2026-12-16

## Status

Accepted.

## Context

MLS gets forward secrecy from deletion. RFC 9420 section 9.2 gives a deletion
schedule: once a key has been used, it and the secrets it was derived from are
to be erased, so a later compromise of the device does not open earlier
messages.

The BEAM cannot do that. Binaries are immutable. A binary over 64 bytes lives
off-heap and is shared by reference, a smaller one is copied by every garbage
collection, and neither can be overwritten in place. A secret that is no
longer referenced stays in memory until the allocator reuses the space. It can
also reach disk through a crash dump.

An implementation in a language with explicit memory control can zeroise. This
one cannot, and saying otherwise would be the worst thing the library could
do.

## Decision

1. **Deletion means dropping the reference.** An operation that consumes a
   secret returns a state that no longer holds it. The library never claims a
   secret has been wiped, and the README says so.
2. **Secrets do not leave through the side door.** Error terms and exceptions
   carry no key material. Erlang puts the arguments of a failed function head
   match and of a failed `crypto` call in the stack trace, so a function that
   takes a key matches in its body and turns a `crypto` error into a bare
   `badarg`. The library does not log. Nothing in `src/` puts a
   secret in ETS, `persistent_term`, the process dictionary or application
   env.
3. **The state term is a secret.** It is opaque, and the caller must keep it
   out of logs, crash reports and `sys:get_state/1` output.
4. **Comparisons are constant-time.** Every tag, MAC and hash compared against
   a value an attacker supplies goes through `crypto:hash_equals/2`.
5. **Randomness comes from `crypto:strong_rand_bytes/1`.** There is no global
   switch that makes it deterministic. Tests that need fixed values pass them
   as arguments.
6. **Keys are checked before use.** An all-zero X25519 or X448 shared secret
   is rejected, as RFC 9180 section 7.1.4 requires. A public key is accepted
   only in the one encoding the RFCs allow. An Ed25519 public key of small
   order is refused: OpenSSL would verify a forged signature under it. A local
   private key of the wrong size or range fails loudly instead of being
   reported as the peer's fault.
7. **A nonce is used once.** The secret tree generation counter is the only
   source of AEAD keys and nonces for messages, and it only moves forward.

## Consequences

- Against an attacker who can read the memory or the disk of a captured host,
  fuin is weaker than a zeroising implementation. The window is the time until
  the memory is reused, which the library does not control.
- That makes it a fit for servers, bridges and gateways, and a poor fit for a
  handheld device in a threat model where devices are captured.
- Operators should turn crash dumps off or protect them
  (`ERL_CRASH_DUMP_BYTES=0`), and should not persist the state unencrypted.
- Short-lived processes limit how long a secret stays reachable. That is the
  caller's choice, because the library has no processes.
