# fuin behind the working group's interop harness

The [interop harness](https://github.com/mlswg/mls-implementations/tree/main/interop)
of the MLS working group is a gRPC service that an implementation puts in
front of itself, and a test runner that drives the clients through scenarios.
This directory holds the service for fuin and a script that runs the
scenarios against it. See [ADR 0004](../../docs/adr/0004-interop-harness.md).

```sh
interop/mlswg/run.sh            # fuin against itself, all seven suites
interop/mlswg/run.sh openmls    # fuin against OpenMLS, suites 1 to 3
interop/mlswg/run.sh mls-rs     # fuin against mls-rs, all seven suites
```

It needs Docker. The results of each scenario file are in `run/`.

`deep_random` takes most of the time. With `FUIN_DRAWN_SUITE` set to a number
it runs on one suite: the one at that place among the suites of the run,
counted round, and three on from there against mls-rs. CI sets it to the
number of the run for a pull request, and leaves it out on `main`, where it
runs on every suite.

## What runs

Every scenario runs once with the handshake as PublicMessage and once as
PrivateMessage. Against itself, on all seven cipher suites. Against another
implementation, with the members of each scenario handed to the two clients
in every way, and those of `deep_random` in one:

- [OpenMLS](https://github.com/openmls/openmls), on the three suites its
  interop client has: 3270 runs, 3006 of them with both in the group.
- [mls-rs](https://github.com/awslabs/mls-rs), on all seven: 7630 runs, 7014
  of them with both in the group.

The scenario files:

- `welcome_join`: joining from a Welcome, with and without an update path,
  with an external PSK, and with the ratchet tree sent beside the Welcome.
- `application`: application messages in order, out of order, and from the
  epoch before. fuin leaves late messages to the caller, so it is the client
  that keeps the group of the epoch before.
- `commit`: empty commits, Add, Remove, Update, GroupContextExtensions,
  external PSKs and resumption PSKs, by reference and by value.
- `external_join`: coming into a group by a commit of one's own, from a
  GroupInfo: plain, with an external PSK, with the tree beside the GroupInfo,
  into a group of four, and again in place of the leaf one had. fuin takes
  such a commit only when its caller says so, and this client always does,
  for whichever leaf the commit replaces.
- `external_proposals`: proposals from outside the group. A member lists an
  external signer, who then proposes an Add, a Remove, an external PSK, a
  resumption PSK and new extensions, one of them twice over with two signers
  listed, and someone asks to be added with a proposal they signed
  themselves. fuin is the member, the signer and the one who asks in turn.
  It takes one who asks only when its caller says so, and this client always
  does. Its signer reads the group, the epoch and its own place in the list
  from a GroupInfo it does not check. `external_reinit` is not run: it ends
  in a ReInit, and `scenarios.escript` names it.
- `together`: our own. Add, Remove, Update, GroupContextExtensions and two
  external PSKs in one commit, then a message from the member who joined.
- `refused`: `all_together_alice_proposes` and `all_together_bob_proposes`
  from `commit`. One member proposes a resumption PSK from before two others
  came in, and a commit removes those two, adds two more and names it. fuin
  follows that commit when another sends it. It does not propose that PSK on
  its own or commit it along with an Add: see ADR 0005. So a run passes if
  the members who do that are not fuin, and must end with `psk` if one is.
  Against OpenMLS 288 of the 768 runs pass and 480 end that way, against
  mls-rs 672 and 1120 of 1792.
- `deep_random`: one scenario of 841 members and 1670 steps. Hundreds of
  Adds and Removes in the commits themselves, hundreds of Updates proposed
  by one member and committed by another, in a group of up to 70, and
  members who come in from outside, some in place of their own leaf. There
  are too many ways to hand that many members out, so the runner draws one,
  anew for every suite and handshake: two runs a suite, and with another
  implementation about half the members are fuin in each. The draw differs
  from run to run, so a failure may not come back on the next. It is a
  finding until it is explained. The result in `run/` names who got which
  member, and the next run removes it.

The check knows the runs to expect before the runner says anything: how
many, on which suites and how many on each, that no two are the same, and
how many have both clients.

## What does not

- `branch` and `reinit` need branching or ReInit, and so does
  `external_reinit` of `external_proposals`. fuin refuses those and the
  client answers them as unimplemented.

## What it does not show

Anything of the features fuin refuses. A run in which no member is fuin is
the other implementation against itself. A failure there is printed as such,
and fails the run all the same.

## Containment

The runner is the working group's Go code and its dependencies, and OpenMLS
and mls-rs are Rust code and their own.

- `fetch.sh` takes the runner, the protobuf file and the scenarios at a pinned
  commit and checks each file against a hash. None of it is in this
  repository, which carries no licence for it.
- The runner is built in a container. Its Go modules are checked against
  `go.sum`. Two faults in how it pairs clients are fixed there, and it
  prints the record of its calls for a run that stopped at a step and no
  other, see ADR 0004.
- OpenMLS and mls-rs are each built in a container from the commit its file
  in `peers/` names. The crates are fetched against a lock file and compiled
  with no network, since compiling runs their code. mls-rs keeps no lock
  file, so `peers/mls-rs.Cargo.lock` is one made here at that commit.
  `peers/lock.sh` makes it again and shows the difference. It is made again,
  never edited: a lock file holds the build to the versions it names, and
  does not say whether they are the ones to want.
- A commit is named by its hash, and GitHub serves a commit of any fork under
  the name of the repository it was forked from. Before a hash is changed,
  `gh api repos/OWNER/REPO/compare/HASH...main --jq .status` must say
  `identical` or `behind`.
- Each runs with a read-only root, no capabilities, limits on memory and
  processes, and a network that holds the containers of the run and has no
  way out.
- The host gives it the scenarios read-only. It reads what the runner prints,
  up to 64 MB, as JSON. On a failure it shows the logs of the containers
  with everything but printable ASCII taken out. It reads no file a container
  can write.
- The images are pinned by digest.

`run/` holds secrets of the run: the runner prints every call of a run that
stopped, but for the scenario it draws. They are throwaway. Do not upload it
as an artifact.

## The client

```sh
cd interop/mlswg
rebar3 eunit
```

- `fuin_harness_client` is the gRPC service.
- `fuin_harness_server` owns every group, so no two calls send from one.
- `fuin_harness_mls` is what each call does with fuin, with no process in it.

`run.sh` links the repository in as `_checkouts/fuin`. Run it once before
using rebar3 here by hand: the build stops without the link, so that `fuin`
is never looked up on Hex. `elp` reads `.elp.toml` here and wants
`rebar3 as test compile` first.

The client keeps a key package that never joins until the node stops, and
listens on the loopback address unless told otherwise.
