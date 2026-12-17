# fuin behind the working group's interop harness

The [interop harness](https://github.com/mlswg/mls-implementations/tree/main/interop)
of the MLS working group is a gRPC service that an implementation puts in
front of itself, and a test runner that drives the clients through scenarios.
This directory holds the service for fuin and a script that runs the
scenarios against it. See [ADR 0004](../../docs/adr/0004-interop-harness.md).

```sh
interop/mlswg/run.sh
```

It needs Docker. The results of each scenario file are in `run/`.

## What runs

Every scenario runs on all seven cipher suites, once with the handshake as
PublicMessage and once as PrivateMessage.

- `welcome_join`: joining from a Welcome, with and without an update path,
  with an external PSK, and with the ratchet tree sent beside the Welcome.
- `application`: application messages in order, out of order, and from the
  epoch before. fuin leaves late messages to the caller, so it is the client
  that keeps the group of the epoch before.
- `commit`: empty commits, Add, Remove, Update, GroupContextExtensions,
  external PSKs and resumption PSKs, by reference and by value.
- `together`: our own. Add, Remove, Update, GroupContextExtensions and two
  external PSKs in one commit, then a message from the member who joined.

## What does not

- `commit/all_together_alice_proposes` and `commit/all_together_bob_proposes`
  name a resumption PSK of an epoch from before a member came in. fuin does
  not propose one: see ADR 0003. The run prints both names.
- `branch`, `external_join`, `external_proposals`, `reinit` and `deep_random`
  need external commits, ReInit, branching or proposals from outside the
  group. fuin refuses those and the client answers them as unimplemented.

## What it does not show

This is fuin against itself. Every member of every group is fuin, so it
checks the client and not interop. Another implementation on the other end is
the next step, and stage 9 of ADR 0001 is open until then.

## Containment

The runner is the working group's Go code and its dependencies.

- `fetch.sh` takes the runner, the protobuf file and the scenarios at a pinned
  commit and checks each file against a hash. None of it is in this
  repository, which carries no licence for it.
- The runner is built in a container. Its Go modules are checked against
  `go.sum`.
- It runs with a read-only root, no capabilities, limits on memory and
  processes, and a network that holds the fuin container and has no way out.
- The host gives it the scenarios read-only. It reads what the runner prints,
  up to 64 MB, as JSON. On a failure it shows the logs of both containers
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
