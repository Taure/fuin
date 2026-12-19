# Changing a group

A group changes by commits. A commit begins an epoch: new secrets, and the
members and keys its proposals leave. This guide starts from a group of
three: `Alice0` at leaf 0, `Bob0` at 1 and `Carol0` at 2, made as in
[Getting started](getting-started.md).

## Proposals

Any member proposes. The others keep the proposal until a commit names it.

```erlang
{ok, Proposal, Bob1} = fuin_group:propose(Bob0, {remove, 2}, #{}),
{ok, {proposal, 1, Ref}, Alice1} = fuin_group:handle(Alice0, Proposal, #{}),
{ok, {proposal, 1, Ref}, Carol1} = fuin_group:handle(Carol0, Proposal, #{}),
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

A group with a commit staged makes no second one: `fuin_group:commit/2`
gives `{error, staged}`.

A member that cannot take the commit the delivery service settled on is out
of the group, whatever the reason: see [Errors](errors.md).

## Being removed

Carol hands the same commit to `fuin_group:handle/3`:

```erlang
{ok, {removed, 0}, Carol2} = fuin_group:handle(Carol1, Commit, #{}).
```

`Carol2` is still in the old epoch. It opens late messages of that epoch and
nothing after. Stop sending with it.

A member who is removed cannot check the commit to the end, so `removed` is
what the sender claimed, not proof: see `t:fuin_group:event/0`. Any member
can claim it. So can anyone with a GroupInfo, if this member's own leaf is
named in `external => {replace, Leaf}`, see below.

## New keys

A member gets a new leaf key with an Update that someone else commits, or
by committing itself: every commit made here with an update path gives its
sender one.

```erlang
{ok, Update, Bob3} = fuin_group:propose(Bob2, update, #{}),
{ok, {proposal, 1, _}, Alice3} = fuin_group:handle(Alice2, Update, #{}),
{ok, #{commit := Commit2}, Waiting2} = fuin_group:commit(Alice3, #{}),
{ok, Alice4} = fuin_group:merge(Waiting2),
{ok, {commit, 0}, Bob4} = fuin_group:handle(Bob3, Commit2, #{}).
```

`fuin_group:commit/2` takes the proposals that wait unless they are named
in `leave`. A commit that is only for a new key names all of
`fuin_group:proposals/1` there.

The signature key and the credential stay. A member whose signature key may
be known to someone else comes back in with `fuin_group:enter/4` and a key
package made with a new signature key pair.

## Pre-shared keys

A commit can mix in a key the members hold from elsewhere. The one who
commits and everyone who takes the commit give the key by its id. The id is
not secret: it travels in the commit.

```erlang
Psks = #{~"psk id" => crypto:strong_rand_bytes(32)},
{ok, #{commit := Commit3}, Waiting3} =
    fuin_group:commit(Alice4, #{proposals => [{psk, ~"psk id"}], psks => Psks}),
{ok, Alice5} = fuin_group:merge(Waiting3),
{ok, {commit, 0}, Bob5} = fuin_group:handle(Bob4, Commit3, #{psks => Psks}).
```

A member without the key gets `{error, psk}`. It hands the commit in again
when it has the key. Until then it cannot go on to that epoch, and sends
nothing with the group it has.

`{resumption, Epoch}` names the resumption PSK of an earlier epoch of this
group, which needs nothing from the caller.

## The tree outside the Welcome

A Welcome carries the ratchet tree unless told not to. For a large group
that is most of its size, and the tree can go another way:

```erlang
{DaveKp, DavePriv} =
    fuin_key_package:new(Suite, fuin_suite:key_pair(Suite), ~"dave", Forever),
{ok, #{welcome := {welcome, Welcome}}, Waiting4} =
    fuin_group:commit(Alice5, #{proposals => [{add, DaveKp}], ratchet_tree => false}),
{ok, Alice6} = fuin_group:merge(Waiting4),
{ok, Dave} = fuin_group:join(Welcome, DaveKp, DavePriv, #{tree => fuin_group:tree(Alice6)}).
```

## Coming in without a Welcome

Someone can come into a group by a commit of their own, from a GroupInfo
that a member gives out. No member has to add them.

This section starts over: a fresh group of three, as at the top, and a new
key package for Dave.

```erlang
{group_info, GroupInfo} = fuin_group:group_info(Alice0, #{}),
{ok, Commit, Dave0} = fuin_group:enter(GroupInfo, DaveKp, DavePriv, #{}).
```

`Dave0` is in the epoch that the commit begins. Dave sends nothing with it
until the delivery service has taken the commit: a GroupInfo of an epoch
that is over gives an epoch that whoever was a member then can read. If the
commit is not taken, he drops the group and starts over from a newer
GroupInfo.

The members take such a commit only when the caller says so. Without
`external`, `fuin_group:handle/3` gives `{error, unsupported}`. The caller
first looks at who is coming in:

```erlang
{ok, #{credential := {basic, ~"dave"}}, undefined} = fuin_group:entering(Commit),
{ok, {entered, 3, undefined}, Alice1} =
    fuin_group:handle(Alice0, Commit, #{external => join}),
{ok, {entered, 3, undefined}, Bob1} =
    fuin_group:handle(Bob0, Commit, #{external => join}).
```

A member who lost its state gets back in the same way, with a new key
package, and names the leaf it had:

```erlang
BobPair2 = fuin_suite:key_pair(Suite),
{BobKp2, BobPriv2} = fuin_key_package:new(Suite, BobPair2, ~"bob", Forever),
{group_info, GroupInfo2} = fuin_group:group_info(Alice1, #{}),
{ok, Commit2, Bob2} =
    fuin_group:enter(GroupInfo2, BobKp2, BobPriv2, #{proposals => [{remove, 1}]}).
```

The others let that leaf be replaced only by the one who held it. That the
credential is the same is not enough: anyone can write `{basic, ~"bob"}`
into a key package. The leaf that comes in is checked as any member is, see
[The caller's part](the-callers-part.md). For a basic credential that is
whether its signature key is the one the application has for that name,
here in `Directory`:

```erlang
{BobPublic2, _} = BobPair2,
Directory = #{~"bob" => BobPublic2},

{ok, #{credential := {basic, Name} = Credential, signature_key := Key}, 1} =
    fuin_group:entering(Commit2),
{1, #{credential := Credential}} = lists:keyfind(1, 1, fuin_group:members(Alice1)),
#{Name := Key} = Directory,
{ok, {entered, 1, 1}, Alice2} =
    fuin_group:handle(Alice1, Commit2, #{external => {replace, 1}}).
```

A certificate may change when its holder comes back in. Then the check is
whether the new one names the same identity, not whether the bytes are the
same.

Whoever holds a GroupInfo can make such a commit. fuin checks the commit,
not whether its sender may be in the group or in that leaf's place: that is
for the caller to decide from what `fuin_group:entering/1` shows. A caller
names its own leaf in `{replace, Leaf}` only for an identity it takes to be
its own. See [ADR 0006](../docs/adr/0006-external-commits.md).

## Proposals from outside

Two kinds of sender who are not in the group can propose to it. Neither can
commit: a member does that, and until then nothing has changed.

This section starts over once more, from the group of three.

The first is one the group lists. A delivery service that removes a member
who is gone, say. The group puts its signature key and a credential in the
`external_senders` extension of its context:

```erlang
{ServicePublic, ServicePrivate} = fuin_suite:key_pair(Suite),
Senders = [#{signature_key => ServicePublic, credential => {basic, ~"service"}}],
Listed = [{5, fuin_encode:external_senders(Senders)}],
{ok, #{commit := Commit3}, Waiting5} =
    fuin_group:commit(Alice0, #{proposals => [{extensions, Listed}]}),
{ok, Alice7} = fuin_group:merge(Waiting5),
{ok, {commit, 0}, Bob7} = fuin_group:handle(Bob0, Commit3, #{}),
Senders = fuin_group:external_senders(Bob7).
```

A proposal of new extensions replaces them all, so one that lists a sender
carries the extensions that stay.

The service has no group. It needs the id of the group and its epoch, and
its place in the list, counted from 0:

```erlang
Remove = fuin_outside:propose(
    Suite, ServicePrivate, fuin_group:id(Alice7), fuin_group:epoch(Alice7), 0, {remove, 2}
),
{ok, {proposal, {external, 0}, Ref2}, Alice8} = fuin_group:handle(Alice7, Remove, #{}),
[{Ref2, {external, 0}, {remove, 2}}] = fuin_group:proposals(Alice8),
{ok, #{commit := Commit4, dropped := []}, _} = fuin_group:commit(Alice8, #{}).
```

The group agreed to the list, so `fuin_group:handle/3` takes such a proposal
without being told to. Whether to commit it is the member's: `leave` keeps
it out, as for any proposal that waits.

The second kind is someone who asks to be added, with an Add for their own
key package:

```erlang
ErinPair = fuin_suite:key_pair(Suite),
{ErinKp, ErinPriv} = fuin_key_package:new(Suite, ErinPair, ~"erin", Forever),
Ask = fuin_outside:ask(ErinKp, ErinPriv, fuin_group:id(Alice7), fuin_group:epoch(Alice7)),
{error, unsupported} = fuin_group:handle(Alice7, Ask, #{}),
{ok, {proposal, new_member, Ref3}, Alice9} =
    fuin_group:handle(Alice7, Ask, #{new_member => true}),
[{Ref3, new_member, {add, ErinKp}}] = fuin_group:proposals(Alice9).
```

Anyone who knows the id and the epoch can send one, so it is taken only with
`new_member`. A commit made here carries the Add itself, so a member that
refused the request follows it all the same. Who may come in is decided
before committing, not here, and by key package: `leave` names one
reference, and the same key package asked for again is another. What waits is an Add like any other: the application looks at
the credential in it before a commit made here takes it, see
[The caller's part](the-callers-part.md). The Welcome of that commit is for
the key package the asker kept.
