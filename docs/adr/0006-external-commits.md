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

1. **Both ways.** `fuin_group:info/2` gives the GroupInfo of the epoch,
   signed, with the external public key and, unless told not to, the tree.
   `enter/4` makes the commit from a GroupInfo and a key package, and
   `handle/3` takes one.
2. **Taking one is said for each call.** `handle/3` takes a commit from
   outside only with `external => true`, and answers `unsupported` without
   it, as before. Who may come in that way, and whose leaf they may replace,
   is a decision about identity, and point 4 of ADR 0003 leaves identity to
   the caller. The signature on such a commit is under a key the commit
   brings, so it shows that the sender holds that key and nothing about who
   the sender is. The credential is in the leaf node of the commit's path,
   which the caller can read before the call. A caller that never passes the
   option is where it was.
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
   commit the group refuses.
5. **The commit made here names external PSKs only.** Whoever comes in holds
   no resumption PSK of the group. One that is received and names one is
   held to [ADR 0005](0005-resumption-after-remove.md): the one who comes in
   counts as the newest member from then on.
6. **The external secret is kept for the epoch.** The state holds one more
   secret, and drops it with the epoch. ADR 0003 said this could be added
   without changing the state. It could not: a group kept from before this
   change has no external secret until its next epoch, and until then
   `info/2` and a commit from outside fail with `badarg`.
7. **An ExternalInit in a member's commit is `proposals`.** It was
   `unsupported`. It is now something the library knows, in a place it may
   not be.
8. **A member that is replaced is told `removed`.** As for any commit that
   removes it, before the path and the PSKs are looked at. `By` is the leaf
   of the one who came in, which may be the leaf the member had.

## Consequences

fuin passes the five scenarios of `external_join` in the working group's
harness, in both directions: against itself on seven suites, against OpenMLS
on its three, and against mls-rs on all seven: 960 runs with another
implementation, 760 of them with both in the group. The interop client takes
every commit from outside, since it has no one to ask.

A GroupInfo is a way in. Whoever has one for the current epoch can come into
a group whose members take such commits, and can replace one member as it
does. A member decides that by what it passes to `handle/3`. The members of a
group should decide alike: one that refuses a commit the others take is left
behind.

Someone outside who has the GroupInfo can make a member do the work of a
commit before the confirmation tag fails: one signature, and a walk of the
tree. A member can do the same today. `max_leaves` bounds it.

`deep_random` is still not fetched. It has nothing left that fuin refuses,
but the runner hands its 650 members to clients at random, and the check of
the runs counts every way to hand them out.

Proposals from outside the group, ReInit, branching and X.509 credentials
are refused as before.
