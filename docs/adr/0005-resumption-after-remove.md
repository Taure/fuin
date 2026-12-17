# ADR 0005: A resumption PSK is held to the members who stay

Date: 2026-12-17

## Status

Proposed. Changes one rule in point 1 of
[ADR 0003](0003-group-scope.md). The rest of that point stands.

## Context

ADR 0003 refuses a commit that names a resumption PSK of an epoch from before
the newest member came in, because that member does not hold the secret. It
counts the newest member before the commit is applied. So a commit that
removes the newest member and names a PSK from before it came is refused,
though everyone who stays could follow it. The ADR calls that stricter than
RFC 9420, and a thing to loosen if another implementation is found to send
it.

One is. Through the working group's interop harness
([ADR 0004](0004-interop-harness.md)), OpenMLS proposes and commits exactly
that in the scenarios `all_together_alice_proposes` and
`all_together_bob_proposes`: two members come in, and a later commit removes
both and names the resumption PSK of the epoch before they came. fuin refused
the commit with `psk` in every run where OpenMLS sent it. A fuin member in a
group with OpenMLS members would be left behind by a commit the rest of the
group takes.

The same scenarios do two more things that ADR 0003 refuses, and this ADR
leaves refused:

- A member proposes that PSK on its own, while the members who do not hold
  it are still in the group.
- The commit that names it also adds members. They get a Welcome that names
  a secret they do not hold, and RFC 9420 section 12.4.3.1 has them refuse
  it. The scenarios never have them join.

## Decision

1. **The newest member is counted among those who stay.** A commit may name
   a resumption PSK of an epoch from before a member came in if it removes
   that member. The epoch is still none from before the newest of the
   members the commit leaves in. This holds for a commit that is received
   and for one made here. A member the commit removes is told so before any
   PSK is looked up, as before.
2. **A commit made here names the Remove with the PSK.** A PSK the caller
   names in `commit/2` goes with a Remove the caller names in the same call.
   One that waits is taken if the Removes the commit takes, named or
   waiting, cover every member who does not hold it, and is left out and
   reported if not.
3. **A proposal on its own is still held to every member.** `propose/3`
   refuses a resumption PSK from before the newest member came in: nothing
   in a proposal says who will be removed.
4. **A commit made here still does not both add a member and name a
   resumption PSK.** The new member could not join. One that is received is
   taken, as before.

## Consequences

A fuin member follows the commit OpenMLS sends in those two scenarios. fuin
does not propose or make what they script, so the scenarios pass only in the
runs where fuin neither proposes that PSK nor commits. The harness runs them
and holds fuin to the refusal in the rest: against OpenMLS on three suites,
288 runs pass and 480 end with `psk`. The 96 in which OpenMLS proposes and
commits and fuin is the member who receives are the ones this ADR turns.

Every member who stays works out the same answer. Each one knows when the
members came in who came after it, and keeps no secret from before it came in
itself, so a PSK it holds is one that those who came before it hold too.

A member who keeps fewer epochs than another refuses a commit that names one
it has dropped. That was so before, and is the caller's limit to set.
