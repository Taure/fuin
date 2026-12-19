# fuin

Messaging Layer Security ([RFC 9420](https://www.rfc-editor.org/rfc/rfc9420)) in pure Erlang.

## Status

Pre-alpha. It passes the working group's test vectors for all seven cipher
suites. It exchanges messages with ts-mls on all seven, in groups with basic
credentials and in groups with X.509 ones, with ts-mls's ECDSA keys rewritten
for three of the suites. Through the working group's interop harness it
passes 27 of 30 scenarios with mls-rs on all seven suites and with OpenMLS on
the three its client has, refuses a part of two, and does not run one, which
ends in a ReInit. It has not been audited. Do not protect real traffic with
it.

To report a vulnerability, see [SECURITY.md](SECURITY.md).

## Install

```erlang
{deps, [fuin]}.
```

OTP 28 or later. No dependencies.

## Use

```erlang
{ok, Suite} = fuin_suite:find(1),
Forever = {0, 16#FFFFFFFFFFFFFFFF},

%% Each client publishes a key package and keeps the private half.
{AliceKp, AlicePriv} = fuin_key_package:new(Suite, fuin_suite:key_pair(Suite), ~"alice", Forever),
{BobKp, BobPriv} = fuin_key_package:new(Suite, fuin_suite:key_pair(Suite), ~"bob", Forever),

%% Alice makes a group and adds Bob.
{ok, Alice0} = fuin_group:create(Suite, ~"a group id", AliceKp, AlicePriv, #{}),
{ok, #{welcome := {welcome, Welcome}}, Waiting} =
    fuin_group:commit(Alice0, #{proposals => [{add, BobKp}]}),

%% The delivery service took the commit, so Alice moves to the next epoch.
{ok, Alice1} = fuin_group:merge(Waiting),
{ok, Bob1} = fuin_group:join(Welcome, BobKp, BobPriv, #{}),

%% They talk.
{ok, Message, Alice2} = fuin_group:seal(Alice1, ~"hello", #{}),
{ok, {application, 0, ~"hello"}, Bob2} = fuin_group:handle(Bob1, Message, #{}).
```

Every call that returns a group returns the one to go on with. The one that
went in is used up: sending from it again uses a key twice.

Nothing here knows the time. The lifetime of a key package is checked only by
a call that is given `now`.

Someone can also come into a group without a Welcome. A member gives out
`fuin_group:group_info/2`, and `fuin_group:enter/4` makes a commit from it.
The members take it with `fuin_group:handle/3` and `external`, which says
whether it may replace a leaf and which. Who may come in that way is for the
caller to decide, from what `fuin_group:entering/1` shows:
[ADR 0006](docs/adr/0006-external-commits.md).

A group can take proposals from senders who are not in it: those it lists
in its `external_senders` extension, and, when the caller says so, someone
who asks to be added. `fuin_outside` makes such proposals and
`fuin_group:handle/3` takes them. A member still commits them:
[ADR 0008](docs/adr/0008-proposals-from-outside.md).

A member is named by a basic credential, as above, or by a chain of
certificates: `fuin_key_package:new/5` takes `{x509, Chain}`, each
certificate as DER and the member's own first. fuin opens no certificate. A
caller that lists X.509 among the types it can judge checks every chain it
meets, with `public_key:pkix_path_validation/3` or its own authority, and
that the first certificate holds the signature key of the leaf it came in.
The chain has the member's own certificate first, and `public_key` wants it
last:

```erlang
-include_lib("public_key/include/public_key.hrl").

%% {ok, SignatureKey} =:= subject_key(First), for each member
%% #{credential := {x509, [First | _]}, signature_key := SignatureKey}
%% of fuin_group:members/1. A certificate is whatever bytes a member brings.
subject_key(Der) ->
    try public_key:pkix_decode_cert(Der, otp) of
        #'OTPCertificate'{
            tbsCertificate = #'OTPTBSCertificate'{
                subjectPublicKeyInfo = #'OTPSubjectPublicKeyInfo'{
                    subjectPublicKey = #'ECPoint'{point = Point}
                }
            }
        } ->
            {ok, Point};
        _ ->
            error
    catch
        error:_ -> error
    end.
```

An authority that signs keys of more than one kind needs the algorithm of the
certificate checked too. A leaf can get a new credential and a new key with
any commit, so what was judged is the credential and the key, not the leaf
index. Before a commit of its own, a caller looks at
`fuin_group:proposals/1` and names in `leave` the Adds and Updates it does
not take. See [ADR 0007](docs/adr/0007-x509-credentials.md).

A message is a term. `fuin_encode:message/1` and `fuin_decode:message/1` take
it to and from the wire. What the group state does and what it leaves to the
caller is in the `fuin_group` module doc and in
[ADR 0003](docs/adr/0003-group-scope.md).

## Guides

- [Getting started](guides/getting-started.md): from nothing to a message.
- [Changing a group](guides/changing-a-group.md): proposals, commits,
  removal, new keys, PSKs, and coming in without a Welcome.
- [The caller's part](guides/the-callers-part.md): identity, delivery,
  storage, time and limits.
- [Errors](guides/errors.md): every reason a `fuin_group` call can give.

## Design

- A pure library. No processes. Group state is a term, and every operation
  returns a new one.
- OTP `crypto` only. No dependencies and no NIFs.
- Conformance is checked against the MLS working group test vectors.
- The BEAM cannot wipe memory. See
  [ADR 0002](docs/adr/0002-secret-handling.md) for what that means for
  forward secrecy.

Build order is in [ADR 0001](docs/adr/0001-scope.md), scope in
[ADR 0003](docs/adr/0003-group-scope.md).

## Tests

```sh
scripts/vectors.sh
rebar3 eunit
```

`scripts/vectors.sh` downloads the test vectors from
[mlswg/mls-implementations](https://github.com/mlswg/mls-implementations) at a
pinned commit into `.vectors/`.

```sh
interop/ts-mls/run.sh
```

runs a scenario against [ts-mls](https://github.com/LukaJCB/ts-mls), both
ways, on every cipher suite. Both sides run in containers, so it needs Docker.
See [interop/ts-mls](https://github.com/Taure/fuin/tree/main/interop/ts-mls).

```sh
interop/mlswg/run.sh
```

runs the working group's interop scenarios against fuin through its gRPC
harness, also in containers. `interop/mlswg/run.sh openmls` and
`interop/mlswg/run.sh mls-rs` run them between fuin and another
implementation. See
[interop/mlswg](https://github.com/Taure/fuin/tree/main/interop/mlswg).

## Licence

Apache-2.0. See [LICENSE](LICENSE).
