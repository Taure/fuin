# Getting started

fuin is a library of functions. It starts no process and keeps nothing: a
group is a term that the caller holds, and every call gives back the next
one. This guide takes two members from nothing to a message.

## Install

```erlang
{deps, [fuin]}.
```

fuin needs OTP 28 or later and has no dependencies of its own.

## A suite and a signature key

A group runs on one of the seven cipher suites of RFC 9420, by number. A
client has a long-term signature key pair in the scheme of that suite.

```erlang
{ok, Suite} = fuin_suite:find(1),
SignaturePair = fuin_suite:key_pair(Suite).
```

## Key packages

A client publishes key packages so that others can add it while it is away.
Each is for one use. The private half stays with the client, and is needed
once, to join.

```erlang
Forever = {0, 16#FFFFFFFFFFFFFFFF},
{BobKp, BobPriv} = fuin_key_package:new(Suite, SignaturePair, ~"bob", Forever),
Published = fuin_encode:message({key_package, BobKp}).
```

Whoever fetches it reads it back:

```erlang
{ok, {key_package, BobKp}} = fuin_decode:message(Published).
```

The lifetime is in seconds since 1970. It is checked only by a call that is
given `now`, see [The caller's part](the-callers-part.md).

## A group

The one who makes a group is its first member. The key package it uses for
that is not published: it only gives the group its first leaf.

```erlang
{ok, Alice0} = fuin_group:create(Suite, ~"a group id", AliceKp, AlicePriv, #{}).
```

Alice adds Bob with a commit. The commit is for the members there are, the
Welcome for those who come in.

```erlang
{ok, #{commit := Commit, welcome := {welcome, Welcome}}, Waiting} =
    fuin_group:commit(Alice0, #{proposals => [{add, BobKp}]}).
```

`Waiting` is still in the old epoch, with the new one staged. When the
delivery service has taken the commit, Alice moves on, and Bob joins from
the Welcome with the private half of his key package:

```erlang
{ok, Alice1} = fuin_group:merge(Waiting),
{ok, Bob1} = fuin_group:join(Welcome, BobKp, BobPriv, #{}).
```

## Messages

```erlang
{ok, Message, Alice2} = fuin_group:seal(Alice1, ~"hello", #{}),
Sent = fuin_encode:message(Message),

{ok, Received} = fuin_decode:message(Sent),
{ok, {application, 0, ~"hello"}, Bob2} = fuin_group:handle(Bob1, Received, #{}).
```

`0` is the leaf of the sender. `fuin_group:members/1` gives the credential
at each leaf.

Every message of the group goes to `fuin_group:handle/3`: application
messages, proposals and commits. What comes back says which it was, see
`t:fuin_group:event/0`.

## The one rule

Every call that gives back a group gives back the one to go on with. The one
that went in is used up: `seal/3` from it again uses a key and a nonce twice.
Keep the new group before the message leaves.

## What a group can tell

```erlang
~"a group id" = fuin_group:id(Bob2),
1 = fuin_group:epoch(Bob2),
1 = fuin_group:me(Bob2),
[{0, #{credential := {basic, ~"alice"}}}, {1, #{credential := {basic, ~"bob"}}}] =
    fuin_group:members(Bob2).
```

Two members are in the same epoch of the same group when
`fuin_group:authenticator/1` gives both the same bytes.
`fuin_group:export/4` gives a secret for use outside MLS that both can
derive:

```erlang
Key = fuin_group:export(Alice2, ~"media", ~"call 7", 32),
Key = fuin_group:export(Bob2, ~"media", ~"call 7", 32).
```

## Next

- [Changing a group](changing-a-group.md): proposals, commits, removal, new
  keys, PSKs and coming in without a Welcome.
- [The caller's part](the-callers-part.md): what fuin leaves to the
  application.
- [Errors](errors.md): every reason a call can give.
