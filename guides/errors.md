# Errors

A call that judges something from outside gives `{error, Reason}`. The
group that went in is unchanged and still good: a message that is refused
moves nothing, so a forged one cannot put a member out of step.

A call that is handed the wrong thing by the application itself, a term of
the wrong shape or an option it does not know, fails with `badarg`. Nothing
else comes out of it: see [The caller's part](the-callers-part.md).

The reasons are those of `t:fuin_group:reason/0`. Most mean one of two
things: the message is not for this state of the group, which is ordinary,
or it was made wrongly, which is a peer that is broken or hostile.

## Not for this state

These come up in normal use.

- `epoch`: the message is of another epoch, or of another group. A commit
  was missed, or this one is late.
- `own`: a PrivateMessage this member sent itself, which the sender cannot
  open, or a commit of its own that is not the one staged.
- `used`: the key of this message was used. It was handed in before.
- `too_far`: the message is more than 1000 ahead of the last one from that
  sender.
- `message`: not a PublicMessage or a PrivateMessage. A Welcome goes to
  `join/4`.
- `unsupported`: a commit by someone who comes in with it, where `external`
  does not allow it or names another leaf. Also a ReInit proposal, which
  fuin does not do.
- `unknown_proposal`: a commit names a proposal this member never got.
- `psk`: a PSK that is named is not among those the caller gave, or is the
  resumption PSK of an epoch this member does not keep.
- `staged`: `commit/2` on a group that has a commit staged. `merge/1` or
  `discard/1` first.
- `nothing`: `merge/1` on a group with nothing staged.

## Joining

From `join/4` and `enter/4`.

- `not_for_me`: the Welcome has no secrets for this key package.
- `cipher_suite`: the Welcome, the GroupInfo or the key package is of
  another suite, or of one fuin does not have.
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
  missing.
- `confirmation_tag`: the commit, the Welcome and this member do not come to
  the same epoch.
- `sender`: the sender is not a member, or may not send that content: a
  proposal from outside the group, for one.
- `application`: application data in a PublicMessage.
- `no_leaf`: a PrivateMessage names a sender outside the tree.
- `invalid_key`: an encryption key or an init key is not one that can be
  encrypted to.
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

- `proposals`: the proposals of a commit do not go together: two for one
  leaf, a Remove of a leaf that is blank, the committer's own Update or
  Remove, a PSK twice, or more in a commit from outside than it may hold.
- `too_many`: more proposals than `max_proposals`.
- `too_large`: the group would have more leaves than `max_leaves`.
- `credential`: a leaf holds a credential of a type that its own list of
  types, or another member's, does not have.
- `capabilities`: a leaf does not list what the group requires.
- `extensions`: a leaf has an extension it does not list, or the group
  context has one fuin does not take.
- `source`: a leaf is of the wrong kind for its place: one from a key
  package in an Update, for one.
- `lifetime`: a key package is outside its lifetime at the `now` given.
- `version`: a key package of another version of MLS.

## What to do with one

A reason from the first list is handled: wait for the commit, drop the
duplicate, merge or discard first. For any other, drop the message and go
on with the group that went in. Nothing in a reason is secret, so it can be
logged. The message and the group cannot.
