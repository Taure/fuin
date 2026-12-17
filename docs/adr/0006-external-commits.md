# ADR 0006: Coming into a group by a commit of one's own

Date: 2026-12-17

## Status

Proposed. Takes external commits and ExternalInit out of point 3 of
[ADR 0003](0003-group-scope.md). The rest of that point stands: proposals
from outside the group, ReInit and branching are refused.

## Context

RFC 9420 section 12.4.3.2 lets someone come into a group without a member
adding it. A member gives out the GroupInfo of the epoch, with the public key
of the epoch's external secret in it. Whoever has it sends a commit that
holds an ExternalInit proposal, and the init secret of the next epoch comes
from that proposal, not from the epoch that ends. The same commit may remove
one leaf, which is how a member who lost its state gets back in.

ADR 0003 refused such a commit and said it could be added later. It is the
part of the RFC whose absence costs a caller most: without it a member who
lost its state waits for another member to remove it and add it again, and a
server that lets clients join on their own has no fuin members.

OpenMLS and mls-rs both send and take these commits, and the working group's
harness has five scenarios for them.

## Decision

1. **Both ways.** `fuin_group:group_info/2` gives the GroupInfo of the
   epoch, signed, with the external public key and, unless told not to, the
   tree. `enter/4` makes the commit from a GroupInfo and a key package, and
   `handle/3` takes one.
2. **Taking one is said for each call, and so is the leaf it may replace.**
   `handle/3` takes a commit from outside only with `external`: `join` for
   one that replaces no leaf, `{replace, Leaf}` for one that replaces that
   leaf. Without it, or if the commit does something else than was said, the
   answer is `unsupported`. It was `sender`. Who may come in that way, and in
   whose place, is a decision about identity, and point 4 of ADR 0003 leaves
   identity to the caller. The signature on such a commit is under a key the
   commit brings, so it shows that the sender holds that key and nothing
   about who the sender is. `entering/1` gives the caller the leaf node of
   the commit's path, with the credential in it, and the leaf it would
   replace. A caller that never passes the option takes no such commit.

   Coming in and replacing someone are two decisions. One switch for both
   would let anyone who may join put any member out, in a caller that only
   asked whether they may join.
3. **What it may hold is what the section lists.** One ExternalInit, one
   Remove at most, PSKs, all inside the commit and none by reference, and an
   update path. Anything else is `proposals`, and no path is `path`. The leaf
   that comes in gets the leftmost blank leaf, as an Add would give it, and
   is checked as the leaf of any commit is. Its signature key is one no
   member has who stays, and if it replaces a leaf its encryption key is not
   that leaf's. Whether it is the same identity as the leaf it replaces is
   the caller's to say.
4. **`enter/4` gives back the group in its new epoch.** There is no epoch
   before it to stay in, so nothing is staged. If the delivery service does
   not take the commit the group is dropped and the caller starts over from
   a newer GroupInfo. The signature of the GroupInfo, the tree hash and the
   tree are checked as `join/4` checks them. The confirmation tag is not:
   only a member can. A GroupInfo that is not of the current epoch gives a
   commit the group refuses, so the caller sends nothing with the group
   until the delivery service has taken the commit.
5. **The commit made here names external PSKs only.** Whoever comes in holds
   no resumption PSK of the group. One that is received and names one is
   held to [ADR 0005](0005-resumption-after-remove.md): the one who comes in
   counts as the newest member from then on.
6. **The external secret is kept for the epoch.** The state holds one more
   secret, and drops it with the epoch. ADR 0003 said this could be added
   without changing the state. It could not: a group kept from before this
   change has no external secret until its next epoch. Until then
   `group_info/2` fails with `badarg` and a commit from outside is
   `unsupported`.
7. **An ExternalInit in a member's commit is `proposals`.** It was
   `unsupported`. It is now something the library knows, in a place it may
   not be.
8. **A member that is replaced is told `removed`.** As for any commit that
   removes it, once the leaf node of the path is checked and before the path
   is opened and the PSKs are looked up. `By` is the leaf of the one who
   came in, which may be the leaf the member had.

## Consequences

fuin passes the five scenarios of `external_join` in the working group's
harness, in both directions: against itself on seven suites, against OpenMLS
on its three, and against mls-rs on all seven: 960 runs with another
implementation, 760 of them with both in the group. The interop client takes
every commit from outside, since it has no one to ask.

A GroupInfo is a way in. Whoever has one for the current epoch can come into
a group whose members take such commits, and can replace a member if they
let it. A member decides that by what it passes to `handle/3`. The members of
a group should decide alike: one that refuses a commit the others take is
left behind.

Written down, not fixed:

- A member that is replaced cannot check the commit past the leaf node of
  its path, so `removed` is what whoever sent the commit claims. For a
  member's commit that takes a key of the group. Here it takes the GroupInfo
  and a caller that named the member's own leaf in `external`. A caller that
  drops its state on `removed` should name its own leaf only for an identity
  it takes to be its own.
- Someone who was a member in an epoch can hand out the GroupInfo of that
  epoch later. Whoever comes in from it gets an epoch that no group is in
  and that the one who handed it out can read. That is why nothing is sent
  with the group of `enter/4` before the delivery service has taken the
  commit. Nothing in the library holds the caller to it.
- `enter/4` does the work of `join/4` on a tree someone else chose: about
  eleven seconds for a tree of 65536 members on suite 1. `max_leaves` bounds
  it.

Someone outside who has the GroupInfo can make a member do the work of a
commit before the confirmation tag fails: one signature, and a walk of the
tree. A member can do the same today. `max_leaves` bounds it.

`deep_random` is still not fetched. It has nothing left that fuin refuses,
but the runner hands its 650 members to clients at random, and the check of
the runs counts every way to hand them out.

Proposals from outside the group, ReInit, branching and X.509 credentials
are refused as before.
