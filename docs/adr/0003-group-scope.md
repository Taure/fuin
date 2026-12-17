# ADR 0003: What the group state takes on, and what it refuses

Date: 2026-12-17

## Status

Accepted. Supersedes the scope lists of [ADR 0001](0001-scope.md). Its build
order and its "never in this library" list stand.

## Context

ADR 0001 put Add, Update, Remove and PreSharedKey proposals with external
pre-shared keys in scope, left resumption out, and said nothing of
GroupContextExtensions. It also said that a stage 8 scenario that needs
something listed as out supersedes the ADR, and is not skipped.

The `passive-client-handling-commit` vectors need both: 14 of the 91 scenarios
commit a GroupContextExtensions proposal, and 14 commit a PreSharedKey
proposal for a resumption PSK of the group's own epoch.

Stage 8 also had to settle what the library does with the parts of RFC 9420
it does not implement. Doing nothing is not an answer: a group whose rules a
member does not follow is one that member will break.

## Decision

1. **In scope, added.** GroupContextExtensions proposals. Resumption PSKs with
   usage `application`, for the epochs of this group that the member was in
   and still keeps. How many it keeps is a limit the caller sets.
2. **Extensions.** The group context may hold the extensions RFC 9420 defines.
   `required_capabilities` is parsed and enforced on every leaf.
   `external_senders` may be there and has no effect: see 3. Any other type is
   refused, at join and in a proposal, because this library lists no extension
   in its own capabilities and so cannot be a member of a group that has one.
3. **Refused, not ignored.** A proposal from outside the group, an external
   commit, a ReInit and an ExternalInit are errors. So are an X.509 credential
   and a resumption PSK with usage `reinit` or `branch`. Each has a reason
   atom, and the tests name each one.
4. **Left to the caller, and said so.** Whether the identity in a credential
   is who it claims to be: the library hands over the leaf nodes and decides
   nothing. The time: lifetimes are checked only against a time the caller
   gives. The order of messages: one of another epoch is refused, not queued.
5. **Limits are part of the state.** The size of the tree, the number of
   proposals an epoch holds and the number of past epochs kept are set when a
   group is created or joined, with defaults of 65536, 1024 and 4. A commit or
   a Welcome that goes past one is refused.
6. **A commit made here is staged.** `commit/2` returns the group still in its
   epoch, with the next epoch beside it. `merge/1` moves on once the delivery
   service has taken the commit. A commit from someone else that arrives first
   is applied and the staged one is dropped. A member never ends up in an
   epoch the group did not enter.
7. **One deviation from the letter of the vectors.** The generator of the
   vectors writes a P-521 private key without leading zero bytes. This library
   takes 66 bytes, as RFC 9180 has it, and the test pads the key. A private
   key never travels, so nothing about the protocol follows from it.

## Consequences

- All of `welcome`, `passive-client-welcome`, `passive-client-handling-commit`
  and `passive-client-random` run, for all seven suites, with no scenario
  filtered.
- A group that uses a feature in 3 cannot have a fuin member. That is a
  smaller set of groups than the RFC allows, and it is the honest one.
- The staged commit means a caller that never calls `merge/1` never advances.
  The module doc says so.
- External commits and ReInit can be added without changing the state type:
  the proposals already decode, and the refusal is one clause.
