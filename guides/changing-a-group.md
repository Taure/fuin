# Changing a group

A group changes by commits. A commit begins an epoch: new secrets, and the
members and keys its proposals leave. This guide starts from a group of
three: Alice at leaf 0, Bob at 1 and Carol at 2.

## Proposals

Any member proposes. The others keep the proposal until a commit names it.

```erlang
{ok, Proposal, Bob1} = fuin_group:propose(Bob0, {remove, 2}, #{}),
{ok, {proposal, 1, Ref}, Alice1} = fuin_group:handle(Alice0, Proposal, #{}),
[{Ref, 1, {remove, 2}}] = fuin_group:proposals(Alice1).
```

What can be proposed is in `t:fuin_group:proposal/0`: an Add, an Update of
the proposer's own keys, a Remove, a PSK, and new extensions for the group
context.

## Commits

A commit takes the proposals that wait, and those given in `proposals`.

```erlang
{ok, #{commit := Commit, welcome := undefined, dropped := []}, Waiting} =
    fuin_group:commit(Alice1, #{}).
```

A proposal that waits and cannot be committed is left out, and its
reference comes back in `dropped`. The caller leaves one out by naming it in
`leave`.

The commit is not applied when it is made. `Waiting` is still in its epoch
and has the next one staged, because the delivery service decides which
commit of an epoch wins:

- it took this one: `fuin_group:merge/1` moves to the staged epoch;
- it took another: hand that one to `fuin_group:handle/3`, which applies it
  and drops what was staged;
- it refused this one and the epoch stands: `fuin_group:discard/1`, and
  commit again.

```erlang
{ok, Alice2} = fuin_group:merge(Waiting),
{ok, {commit, 0}, Bob2} = fuin_group:handle(Bob1, Commit, #{}).
```

A group with a commit staged makes no second one: `commit/2` gives
`{error, staged}`.

## Being removed

Carol hands the same commit to `handle/3`:

```erlang
{ok, {removed, 0}, Carol2} = fuin_group:handle(Carol1, Commit, #{}).
```

`Carol2` is the group as it was. It opens late messages of its epoch and
nothing after. A member who is removed cannot check the commit to the end,
so `removed` is what the sender claimed: see `t:fuin_group:event/0`.

## New keys

A member replaces its keys with an Update that someone else commits, or by
committing itself. Every commit made here with an update path gives its
sender a new leaf key, and a commit with no proposals is the plain way to
get one.

```erlang
{ok, Update, Bob3} = fuin_group:propose(Bob2, update, #{}),
{ok, {proposal, 1, _}, Alice3} = fuin_group:handle(Alice2, Update, #{}),
{ok, #{commit := Commit2}, Waiting2} = fuin_group:commit(Alice3, #{}).
```

## Pre-shared keys

A commit can mix in a key the members hold from elsewhere. The one who
commits and everyone who takes the commit give the key by its id:

```erlang
Psks = #{~"psk id" => Secret},
{ok, #{commit := Commit3}, Waiting3} =
    fuin_group:commit(Alice4, #{proposals => [{psk, ~"psk id"}], psks => Psks}),
{ok, {commit, 0}, Bob5} = fuin_group:handle(Bob4, Commit3, #{psks => Psks}).
```

A member without the key gets `{error, psk}` and cannot go on to that
epoch. `{resumption, Epoch}` names the resumption PSK of an earlier epoch of
this group, which needs nothing from the caller.

## The tree outside the Welcome

A Welcome carries the ratchet tree unless told not to. For a large group
that is most of its size, and the tree can go another way:

```erlang
{ok, #{welcome := {welcome, Welcome}}, Waiting4} =
    fuin_group:commit(Alice5, #{proposals => [{add, DaveKp}], ratchet_tree => false}),
{ok, Alice6} = fuin_group:merge(Waiting4),
{ok, Dave} = fuin_group:join(Welcome, DaveKp, DavePriv, #{tree => fuin_group:tree(Alice6)}).
```

## Coming in without a Welcome

Someone can come into a group by a commit of their own, from a GroupInfo
that a member gives out. No member has to add them.

```erlang
{group_info, GroupInfo} = fuin_group:group_info(Alice0, #{}),
{ok, Commit, Dave0} = fuin_group:enter(GroupInfo, DaveKp, DavePriv, #{}).
```

The members take such a commit only when the caller says so. Without
`external`, `handle/3` gives `{error, unsupported}`. The caller first looks
at who is coming in:

```erlang
{ok, #{credential := {basic, ~"dave"}}, undefined} = fuin_group:entering(Commit),
{ok, {entered, 3, undefined}, Alice1} =
    fuin_group:handle(Alice0, Commit, #{external => join}).
```

A member who lost its state gets back in the same way, and names the leaf
it had. The others allow exactly that leaf to be replaced:

```erlang
{ok, Commit2, Bob2} =
    fuin_group:enter(GroupInfo2, BobKp, BobPriv, #{proposals => [{remove, 1}]}),
{ok, _, 1} = fuin_group:entering(Commit2),
{ok, {entered, 1, 1}, Alice2} =
    fuin_group:handle(Alice1, Commit2, #{external => {replace, 1}}).
```

Whoever holds a GroupInfo can make such a commit. fuin checks the commit,
not whether its sender may be in the group or in that leaf's place: that is
for the caller to decide from what `entering/1` shows. See
[ADR 0006](../docs/adr/0006-external-commits.md).
