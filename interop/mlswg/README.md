# fuin behind the working group's interop harness

The [interop harness](https://github.com/mlswg/mls-implementations/tree/main/interop)
of the MLS working group is a gRPC service that an implementation puts in
front of itself, and a test runner that drives the clients through scenarios.
This directory holds the service for fuin and a script that runs the
scenarios against it. See [ADR 0004](../../docs/adr/0004-interop-harness.md).

```sh
interop/mlswg/run.sh            # fuin against itself, all seven suites
interop/mlswg/run.sh openmls    # fuin against OpenMLS, suites 1 to 3
```

It needs Docker. The results of each scenario file are in `run/`.

## What runs

Every scenario runs once with the handshake as PublicMessage and once as
PrivateMessage. Against itself, on all seven cipher suites. Against
[OpenMLS](https://github.com/openmls/openmls), on the three suites its
interop client has, with the members of each scenario handed to the two
clients in every way: 2976 runs, 2772 of them with both in the group.

- `welcome_join`: joining from a Welcome, with and without an update path,
  with an external PSK, and with the ratchet tree sent beside the Welcome.
- `application`: application messages in order, out of order, and from the
  epoch before. fuin leaves late messages to the caller, so it is the client
  that keeps the group of the epoch before.
- `commit`: empty commits, Add, Remove, Update, GroupContextExtensions,
  external PSKs and resumption PSKs, by reference and by value.
- `together`: our own. Add, Remove, Update, GroupContextExtensions and two
  external PSKs in one commit, then a message from the member who joined.
- `refused`: `all_together_alice_proposes` and `all_together_bob_proposes`
  from `commit`. One member proposes a resumption PSK from before two others
  came in, and a commit removes those two, adds two more and names it. fuin
  follows that commit when another sends it. It does not propose that PSK on
  its own or commit it along with an Add: see ADR 0005. So a run passes if
  the members who do that are not fuin, and must end with `psk` if one is.
  Against OpenMLS 288 of the 768 runs pass and 480 end that way.

## What does not

- `branch`, `external_join`, `external_proposals`, `reinit` and `deep_random`
  need external commits, ReInit, branching or proposals from outside the
  group. fuin refuses those and the client answers them as unimplemented.

## What it does not show

Suites 4 to 7 through the harness against another implementation: OpenMLS's
client has suites 1 to 3. A run in which no member is fuin is OpenMLS against
itself. A failure there is printed as such, and fails the run all the same.

## Containment

The runner is the working group's Go code and its dependencies, and OpenMLS
is Rust code and its own.

- `fetch.sh` takes the runner, the protobuf file and the scenarios at a pinned
  commit and checks each file against a hash. None of it is in this
  repository, which carries no licence for it.
- The runner is built in a container. Its Go modules are checked against
  `go.sum`. Two faults in how it pairs clients are fixed there, see ADR 0004.
- OpenMLS is built in a container from the commit `peers/Dockerfile.openmls`
  names. Its crates are fetched against `Cargo.lock` and compiled with no
  network, since compiling runs their code.
- Each runs with a read-only root, no capabilities, limits on memory and
  processes, and a network that holds the containers of the run and has no
  way out.
- The host gives it the scenarios read-only. It reads what the runner prints,
  up to 64 MB, as JSON. On a failure it shows the logs of the containers
  with everything but printable ASCII taken out. It reads no file a container
  can write.
- The images are pinned by digest.

`run/` holds the secrets of the run: the runner prints every call. They are
throwaway. Do not upload it as an artifact.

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
