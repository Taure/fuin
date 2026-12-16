# ADR 0001: Scope, shape and build order

Date: 2026-12-16

## Status

Accepted.

## Context

MLS (RFC 9420) gives a group end-to-end encryption with forward secrecy and
post-compromise security. Implementations exist in C++, Rust, Kotlin, Java,
Go, TypeScript, Python and Ruby. None exists for the BEAM, so an Erlang or
Elixir system that wants to be a group member (a bot, a bridge, a gateway) or
to validate what it relays has to call out to another runtime.

OTP `crypto` already has every primitive the seven RFC 9420 ciphersuites need.
What is missing is the protocol.

## Decision

**A pure library.** No processes and no application callback. Group state is
an opaque term. Every operation takes a state and returns a new one, so a
commit that fails validation leaves the caller holding the old state. The
caller owns persistence, concurrency and transport.

**OTP `crypto` only.** No dependencies and no NIFs. HKDF and HPKE (RFC 9180,
base mode) are internal modules composed from `crypto` calls.

**The ciphersuite is data.** A suite is a map naming a KEM, a hash, an AEAD
and a signature scheme. All seven suites of RFC 9420 section 17.1 are
supported, because OTP `crypto` has every primitive they name and the vectors
cover all seven. No vector is filtered by suite.

**The working group vectors are the gate.** They are fetched at a pinned
commit of `mlswg/mls-implementations`, not vendored: the set is about 12 MB
and that repository carries no licence. Each stage merges when its files pass.

| Stage | Builds | Vector files |
|---|---|---|
| 1 | Wire codec, tree math | `tree-math`, `deserialization` |
| 2 | HKDF, HPKE, labelled sign and encrypt, ref hashes | RFC 9180, `crypto-basics` |
| 3 | Key schedule, secret tree, transcript hashes, PSK secret | `key-schedule`, `secret-tree`, `transcript-hashes`, `psk_secret` |
| 4 | Message structs | `messages` |
| 5 | Message framing | `message-protection` |
| 6 | Ratchet tree, tree hash, parent hash, validation | `tree-validation`, `tree-operations` |
| 7 | TreeKEM | `treekem` |
| 8 | Group state: proposals, commits, Welcome, join | `welcome`, `passive-client-*` |
| 9 | Live interop through the working group harness | interop scenarios |

**In scope.** Basic credentials. Add, Update, Remove and PreSharedKey
proposals. Commits with an update path. Welcome. Public and private messages.
External pre-shared keys are in because the vectors need them: all 91
scenarios in `passive-client-handling-commit` and 28 of 56 in
`passive-client-welcome` carry one.

**Out for now.** ReInit, external commits, X.509 credentials, resumption and
subgroup branching. The wire types decode them from stage 4, so adding the
behaviour later does not change the state type.

**Never in this library.** A delivery service, an authentication service,
storage, or a transport.

## Consequences

- Passing the vectors shows the output is correct. It does not show the code
  is free of side channels or that a caller cannot misuse it. An external
  audit comes before anyone relies on it.
- A vector for a feature that is not supported is filtered by name in the
  test. The filter list is the honest statement of what is missing.
- If a stage-8 scenario turns out to need something listed as out, this ADR is
  superseded rather than the scenario skipped.
