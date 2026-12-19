# ADR 0008: Proposals from outside the group

Date: 2026-12-19

## Status

Proposed. Takes proposals from outside the group out of point 3 of
[ADR 0003](0003-group-scope.md), and changes what point 2 says of
`external_senders`. Takes the `external_proposals` scenarios out of point 5
of [ADR 0004](0004-interop-harness.md).

## Context

RFC 9420 section 12.1.8 has two senders that are not members. An external
sender is listed in the `external_senders` extension of the group context,
with a signature key and a credential, and may propose an Add, a Remove, a
PSK, a ReInit or new extensions. Someone who wants in may send an Add for
its own key package, signed with the key of that key package.

ADR 0003 refused both. A delivery service that removes a member who has gone
is the common use of the first, and a room that anyone may ask to enter of
the second. A group that listed external senders could be joined, and the
list had no effect and its body was never read.

Neither sender has the group's secrets. Their messages are PublicMessages
with no membership tag, and the signature covers the group id and the epoch
and nothing else of the group.

## Decision

1. **A listed sender is taken without being asked for.** The group opted in
   when a commit put the sender in its context, and every member agreed to
   that context. `fuin_group:handle/3` takes its proposal as it takes a
   member's, and gives `{proposal, {external, Index}, Ref}`. A group with no
   list, or a place past its end, gives `sender`.
2. **Someone who asks to be added is taken only when the caller says so.**
   Anyone can send such a message to any group whose id and epoch they know,
   and a proposal that is taken waits in the state of every member. Without
   `new_member => true` it gives `unsupported`, as a commit from outside does
   without `external` ([ADR 0006](0006-external-commits.md)). With it the key
   package is checked on the way in for what no commit could mend: its
   signatures, its suite, its lifetime, its own credential and what the
   group requires. Whether its credential type fits the members is not
   checked there. That depends on who is in the tree, a commit may remove a
   member with the same stroke, and a member that had refused the request
   could not follow that commit. One that does not fit is left out when a
   commit is made here. The members of a group take these by
   one rule. A commit names the Add by its reference, so a member that
   refused it, or never got it, cannot follow that commit and gets
   `unknown_proposal`. Whether the one who asks may come in is judged before
   committing, with `proposals/1` and `leave`.
3. **What they may send is held.** An external sender: Add, Remove, PSK,
   ReInit, group context extensions. One who asks: an Add of the key package
   whose key signed the message. Anything else, an Update or a commit among
   them, gives `sender`. A membership tag on either gives `membership_tag`.
4. **A proposal from outside is committed like any other.** By reference,
   by a member. It counts toward the limits of ADR 0003 and is left out of a
   commit made here by the same rules. A ReInit waits and is never
   committed here, from outside as from a member.
5. **The list is read.** The body of `external_senders` is decoded where a
   group context comes in or changes: at creation, a join, an entry from a
   GroupInfo, and in a proposal of new extensions. One that does not decode,
   or is there twice, gives `extensions`. So does a credential in it that no
   leaf may hold: an X.509 chain that is empty, longer than 16 or holds an
   empty certificate ([ADR 0007](0007-x509-credentials.md)). A signature key
   in it that is not one of the suite is found when it is used, and gives
   `signature_key`.
6. **Whom the list names is the caller's.** Section 5.3.1 has the
   credential of an external sender judged when it is listed. That is the
   same judging as of a member's credential, and it is left where ADR 0003
   point 4 left that: `fuin_group:external_senders/1` gives the list, and the
   caller looks at it after joining and after any commit that changes the
   extensions, and before it commits a proposal that does.
7. **Sending is a module of its own.** `fuin_outside:propose/6` for a listed
   sender and `fuin_outside:ask/4` for one who asks. Neither takes a group:
   the sender has none. They take the group id and the epoch, which the
   sender has to learn from someone.

## Consequences

The sender of a proposal in `proposals/1` and in the `proposal` event is no
longer always a leaf index: it is that, `{external, Index}` or `new_member`.
A caller that matched an integer there still does for members.

An external sender can propose to remove anyone, and to replace the
extensions, the list of external senders among them. A proposal does nothing
until a member commits it, and `proposals/1` and `leave` are how a caller
keeps one out. A caller that commits whatever waits gives a listed sender
the say of a member.

The signature of a sender outside covers the group id and the epoch, not the
group context. A proposal is good for any group with that id in that epoch
that lists that key, and a request to be added for any such group that takes
them: no list ties it to one. Group ids that are random and long, which the
RFC asks for, keep that to one group.

A caller that sets `new_member => true` for everything lets anyone fill the
list of what waits, up to the limit of ADR 0003. One key package is enough
for that: the same Add with other authenticated data is another proposal.
A proposal from outside has no membership tag either, so whoever carries one
signed with ECDSA can make a second that verifies. Neither does more than
dropping the message would. The delivery service is where to hold it back.

A member whose `new_member` differs from the others' is left behind by the
first commit that names such an Add. A commit made here could carry the Add
itself and not its reference, and every member could follow it whatever it
did with the request. That is not done here: it changes what `dropped` and
`leave` mean for one kind of proposal, and is left for a later decision.

A group kept from before this, whose list of external senders does not
decode or names a credential no leaf may hold, can no longer commit or follow a commit: every such call gives
`extensions`. No group made or joined with this library since has one.

The working group's interop harness has eight scenarios for this. Seven run,
with fuin as member, as external signer and as the one who asks, against
OpenMLS and mls-rs. The eighth ends in a ReInit and is not run:
`scenarios.escript` names it.

ReInit and branching are refused as before.
