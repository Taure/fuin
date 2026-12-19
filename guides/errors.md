# Errors

A call that judges something from outside gives `{error, Reason}`. The
group that went in is unchanged: a message that is refused moves nothing, so
a forged one cannot put a member out of step.

A call that is handed the wrong thing by the application itself, a term of
the wrong shape or an option it does not know, fails with `badarg`. Nothing
else comes out of it: see [The caller's part](the-callers-part.md).

The reasons are those of `t:fuin_group:reason/0`. Most mean one of two
things: the message is not for this state of the group, which is ordinary,
or it was made wrongly, which is a peer that is broken or hostile. From
`fuin_group:propose/3` and `fuin_group:commit/2` a reason is about the
proposals the caller gave, not about a peer.

## A commit that is refused

One case needs more than dropping the message. If a commit is refused, for
any reason, and the delivery service says it is the commit of the epoch,
this member cannot follow the group. The group that went in stays in an
epoch the others have left, and every member that commit removed still
holds the keys of that epoch.

Stop sending with it. Hand the commit in again if what was missing can be
had, a PSK for one. Otherwise come back in with `fuin_group:enter/4`, with
`{remove, Leaf}` for the leaf this member had, and drop the group it had.

The same holds for a member that gets messages of a later epoch and never
the commit that began it.

## Not for this state

These come up in normal use.

- `epoch`: the message is of another epoch, or of another group. A commit
  was missed, or this one is late. A commit handed in twice gives it too.
- `own`: a PrivateMessage this member sent itself, which the sender cannot
  open, or a commit of its own that is not the one staged.
- `used`: the key of this message is gone. It was handed in before, or it
  fell out of the 1000 keys kept for messages that arrive late.
- `too_far`: the message is more than 1000 past the next one expected from
  that sender.
- `message`: not a PublicMessage or a PrivateMessage. A Welcome goes to
  `fuin_group:join/4`.
- `unsupported`: a commit by someone who comes in with it, where `external`
  does not allow it or names another leaf, or where this group was kept
  from before fuin took such commits. An Add from someone outside who asks
  to be added, without `new_member`. Also a ReInit proposal, which fuin does
  not do.
- `unknown_proposal`: a commit names a proposal this member never got, or
  refused: an Add from someone who asks to be added, which a member of
  another implementation took and named by its reference. A commit made by
  fuin carries such an Add by value.
- `psk`: a PSK that is named is not among those the caller gave, or is a
  resumption PSK this member cannot use. For a commit, see above.
- `staged`: `fuin_group:commit/2` on a group that has a commit staged.
  `fuin_group:merge/1` or `fuin_group:discard/1` first.
- `nothing`: `fuin_group:merge/1` on a group with nothing staged.

## Joining

From `fuin_group:join/4` and `fuin_group:enter/4`.

- `not_for_me`: the Welcome has no secrets for this key package, or the
  private keys given are not those of its leaf. `fuin_group:create/5` gives
  it too.
- `cipher_suite`: the Welcome, the GroupInfo or the key package is of
  another suite, or of one fuin does not have. An Add of a key package of
  another suite gives it too.
- `no_tree`: neither the Welcome or GroupInfo nor `tree` gave a ratchet
  tree.
- `tree_hash`: the tree is not the one the GroupInfo was signed over.
- `invalid_tree`: the list of nodes is not a tree: a parent where a leaf
  belongs, or a blank node at the end.
- `signer`: the GroupInfo names a signer that is no member.
- `not_a_member`: the tree of the Welcome does not hold the leaf of this
  key package.
- `external_pub`: the GroupInfo carries no usable key to come in by.
- `too_large`: the tree has more leaves than `max_leaves`.

## Wrongly made

Someone sent what a correct member would not, or the bytes were changed on
the way.

- `malformed`: the bytes inside are not the struct they should be.
- `decrypt`: a ciphertext does not open under the key it should.
- `signature`: a signature does not hold: of a message, a leaf node, a key
  package or a GroupInfo.
- `signature_key`: a signature key is not in the encoding of the suite, so
  no signature was checked under it.
- `membership_tag`: the tag of a PublicMessage from a member is wrong or
  missing, or a PublicMessage from outside the group has one.
- `confirmation_tag`: the commit, the Welcome and this member do not come to
  the same epoch.
- `sender`: the sender is not a member, or may not send that content: an
  Update from outside the group, for one, or a proposal from an external
  sender the group does not list. A PrivateMessage that names a blank leaf
  or one outside the tree gives it too.
- `application`: application data in a PublicMessage.
- `invalid_key`: an encryption key or an init key is not one that can be
  encrypted to, or the init key of a key package is its leaf key.
- `duplicate_key`: a key that must be new is held by another member or
  another node.
- `parent_hash`, `unmerged_leaves`: the tree does not show that its parents
  were set by the members under them.
- `path`: a commit has no update path where one is needed, or the path does
  not fit the tree.
- `leaf`: the leaf of an update path is not one a commit may carry.
- `no_key`, `path_secret`: the update path holds nothing this member can
  open, or what it opens is not a path secret.

## Against the rules of the group

The proposal, the commit or the leaf is well made and not allowed.

- `proposals`: the proposals of a commit do not go together. For example:
  two for one leaf, a Remove of a leaf that is blank, the committer's own
  Update or Remove, an Update that keeps the old key, a PSK twice, or more
  in a commit from outside than it may hold.
- `too_many`: more proposals than `max_proposals`.
- `too_large`: the group would have more leaves than `max_leaves`.
- `credential`: a leaf holds a credential of a type that its own list of
  types, or another member's, does not have. Also an X.509 chain that is
  empty, longer than 16, or holds an empty certificate.
- `capabilities`: a leaf does not list what the group requires.
- `extensions`: a leaf has an extension it does not list, or the group
  context has one fuin does not take, or a list of external senders that
  does not decode, is there twice or names a credential no leaf may hold.
- `source`: a leaf is of the wrong kind for its place: one from a key
  package in an Update, for one.
- `lifetime`: a key package is outside its lifetime at the `now` given.
- `version`: a key package of another version of MLS.

## What to do with one

A reason from "Not for this state" is handled: wait for the commit, drop
the duplicate, merge or discard first. For any other, drop the message and
go on with the group that went in, unless the message was the commit of the
epoch: see the top.

Nothing in a reason is secret, so it can be logged. The message and the
group cannot. Keep reasons to your own logs and do not send them back to a
peer: which one comes back can tell it what this member holds, a PSK for
one.
