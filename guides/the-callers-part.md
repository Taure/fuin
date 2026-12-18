# The caller's part

fuin does the protocol. This is what it leaves to the application, and what
goes wrong if it is not done.

## Who a member is

fuin checks that a leaf is signed with the key the leaf holds. It does not
know whether `~"alice"` is Alice. The application checks the credential of
every member: after joining, after every commit, and for the proposals that
wait before it commits them. `fuin_group:members/1` and
`fuin_group:proposals/1` give what to check.

A basic credential is a name and nothing else, so the check is whatever the
application has: a directory, a key it pinned before. An X.509 credential is
a chain of certificates, which fuin never opens. The README shows the check,
and [ADR 0007](../docs/adr/0007-x509-credentials.md) why it is the
caller's.

A leaf can get a new credential and a new key with any commit. What was
judged is the credential and the key, not the leaf index.

## The delivery service

MLS needs something that carries messages and puts the commits of an epoch
in one order. fuin has no part in that. It expects of it:

- every member gets the same commit for an epoch. A group that staged a
  commit of its own waits to hear which one won;
- commits arrive in order. A message of another epoch is refused with
  `{error, epoch}` and not kept: the application holds it back or drops it;
- within an epoch, messages of one sender may arrive out of order. The keys
  for those that were skipped are kept, up to 1000 of them a sender.

A message handed in twice is refused with `{error, used}`.

## One owner for a group

A group term used twice sends two messages under one key and nonce, which
gives both away. So:

- one process, or one row with a lock, owns a group;
- the group that a call gives back is stored before the message leaves;
- a group restored from an old copy should not send. Its member comes back
  in with `fuin_group:enter/4`.

## Keeping a group

A group is plain data. `term_to_binary/1` stores it and `binary_to_term/1`
brings it back. It holds the member's private keys and the secrets of the
epoch:

- store it encrypted;
- keep it out of logs, crash reports and `sys:get_state/1`;
- turn crash dumps off, or protect them.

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

`create/5`, `propose/3`, `commit/2` and `handle/3` take it. `join/4` and
`enter/4` do not: a member's leaf stays in the tree long after its key
package ran out.

## Limits

A group has three limits, set when it is created or joined:

- `max_leaves`, 65536 unless said: how large the tree may get;
- `max_proposals`, 1024: how many proposals an epoch may hold;
- `kept_epochs`, 4: how many epochs a resumption PSK may come from.

The members of a group should hold to the same limits. A commit that one of
them refuses as too large, the others move on with.

A key package is public, so anyone can make a Welcome for it, and checking
the tree of a Welcome costs time in step with its size. Set `max_leaves` to
what the application expects of a group.

## What comes off the wire

`fuin_decode:message/1` takes untrusted bytes and never raises. The term it
gives is up to 60 times the size of the input, so limit the size of what is
read. A term shares memory with the bytes it was read from: see
`m:fuin_decode`.

## Errors and secrets

A call that is handed something from outside gives `{error, Reason}`, see
[Errors](errors.md). A call that is handed the wrong thing by the
application fails with `badarg`, and with nothing else: no secret is in the
exception or the stack trace.
