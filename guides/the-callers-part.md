# The caller's part

fuin does the protocol. This is what it leaves to the application, and what
goes wrong if it is not done.

## Who a member is

fuin checks that a leaf is signed with the key the leaf holds. It does not
know whether `~"alice"` is Alice. The application checks the credential of
every member:

- of a key package, before it proposes or commits an Add of it;
- of the proposals that wait, before a commit made here takes them:
  `fuin_group:proposals/1` shows them, and `leave` keeps one out;
- after joining or entering, and after every commit it takes:
  `fuin_group:members/1`.

After a commit, a member that was added has the secrets of the epoch. The
check before is the one that keeps someone out.

A basic credential is a name and nothing else, so the check is whatever the
application has: a directory, a key it pinned before. An X.509 credential is
a chain of certificates, which fuin never opens. The README shows the check,
and [ADR 0007](../docs/adr/0007-x509-credentials.md) why it is the
caller's.

A leaf can get a new credential and a new key with any commit. What was
judged is the credential and the key, not the leaf index.

A group can list senders who are not members and may propose to it, in its
`external_senders` extension. Each has a signature key and a credential,
and fuin judges neither. `fuin_group:external_senders/1` gives the list. The
application looks at it after joining, after a commit that changes the
extensions, and before it commits a proposal that does. Whoever is on it can
propose to remove any member, and a commit that takes whatever waits does
what they propose: see
[Changing a group](changing-a-group.md#proposals-from-outside).

## The delivery service

MLS needs something that carries messages and puts the commits of an epoch
in one order. fuin has no part in that. It expects of it:

- every member gets the same commit for an epoch. A group that staged a
  commit of its own waits to hear which one won;
- commits arrive in order. A message of another epoch is refused with
  `{error, epoch}` and not kept. Nothing in it has been checked, so the
  application bounds what it holds back;
- within an epoch, messages of one sender may arrive out of order. The keys
  for those that were skipped are kept, up to 1000 a sender for each of
  application and handshake messages.

A member that gets messages of a later epoch has missed a commit. Until it
has that commit it sends nothing: the epoch it is in may hold members the
commit removed, and they read what is sent in it. The same holds for a
member that cannot take the commit, see [Errors](errors.md). The epoch a
message names has not been checked either: take the word of the delivery
service that a commit is missing, not of the message alone.

A PrivateMessage handed in twice in its epoch is refused with
`{error, used}`. That does not make delivery exactly once. A proposal sent
as a PublicMessage is taken again, under the same reference. A member can
encrypt another member's message again under a new key. An application that
must act once on a message puts an id of its own in the data.

## One owner for a group

A group term used twice sends two messages under one key. Only four random
bytes keep their nonces apart, and the members take the first and refuse the
second. So:

- one process, or one row with a lock, owns a group;
- the group that a call gives back is stored before the message leaves;
- a group restored from an old copy should not send. Its member comes back
  in with `fuin_group:enter/4`, with `{remove, Leaf}` for the leaf it had,
  and drops the old group.

## Keeping a group

A group is plain data. `term_to_binary/1` stores it and `binary_to_term/1`
brings it back. It holds the member's private keys and the secrets of the
epoch:

- store it under authenticated encryption, and call `binary_to_term/1` only
  on bytes that opened under that key. fuin does not check a group that is
  brought back;
- keep no old copies. Each copy holds the keys of its epoch, so a backup, a
  log of writes or a store that keeps old rows undoes the forward secrecy
  that dropping them gives;
- keep it out of logs, crash reports and `sys:get_state/1`. Give the process
  that owns it a `format_status/1` that leaves it out;
- turn crash dumps off, or protect them.

A match that fails puts what it was matched against in the error, and a
group is in most of what `fuin_group` gives back. So code that runs for real
takes a result with a `case` that has a clause for everything:

```erlang
take(Group, Message) ->
    case fuin_group:handle(Group, Message, #{}) of
        {ok, {application, Sender, Data}, Next} -> {deliver, Sender, Data, Next};
        {ok, Event, Next} -> {changed, Event, Next};
        {error, Reason} -> {refused, Reason, Group}
    end.
```

The BEAM cannot wipe memory. A secret that fuin has dropped stays in memory
until the space is used again, which is weaker than what RFC 9420 asks for.
[ADR 0002](../docs/adr/0002-secret-handling.md) says what that means and
where fuin fits.

## The time

Nothing in fuin knows the time. The lifetime of a key package is checked by
a call that is given `now`, in seconds since 1970, and by no other:

```erlang
Now = erlang:system_time(second),
{error, lifetime} =
    fuin_group:commit(Alice, #{proposals => [{add, Old}], now => Now}).
```

`fuin_group:create/5`, `fuin_group:propose/3`, `fuin_group:commit/2` and
`fuin_group:handle/3` take it. `fuin_group:join/4` and `fuin_group:enter/4`
do not: a member's leaf stays in the tree long after its key package ran
out.

A call that is not given `now` takes a key package of any lifetime. fuin
sets no longest lifetime either: RFC 9420 section 7.2 asks the application
to choose one, and to refuse a key package that asks for more.

## Limits

A group has three limits, set when it is created, joined or entered:

- `max_leaves`, 65536 unless said: how large the tree may get;
- `max_proposals`, 1024: how many proposals an epoch may hold;
- `kept_epochs`, 4: how many epochs a resumption PSK may come from.

The members of a group should hold to the same limits. A commit that one of
them refuses as too large, the others move on with.

A key package is public, so anyone can make a Welcome for it, and checking
the tree of a Welcome costs time in step with its size. Set `max_leaves` to
what the application expects of a group. [What a group costs](costs.md) has
the numbers.

## What comes off the wire

`fuin_decode:message/1` takes untrusted bytes and never raises. The term it
gives is up to 60 times the size of the input, and reading takes up to 100
times, so limit the size of what is read. A term shares memory with the
bytes it was read from: see `m:fuin_decode`.

## Errors and secrets

A call that is handed something from outside gives `{error, Reason}`, see
[Errors](errors.md). A call that is handed the wrong thing by the
application fails with `badarg`, and with nothing else: no secret is in the
exception or the stack trace.
