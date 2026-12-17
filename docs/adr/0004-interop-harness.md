# ADR 0004: The client for the working group's interop harness

Date: 2026-12-17

## Status

Proposed.

## Context

Stage 9 of [ADR 0001](0001-scope.md) is live interop through the working
group's harness. The harness is a gRPC service, `MLSClient`, that every
implementation puts in front of itself, and a test runner in Go that drives
the clients through scenarios written as JSON.

A client for it needs HTTP/2, protobuf and processes that hold groups between
calls. ADR 0001 gives the library none of these: no dependencies, no
processes.

The working group's repository carries no licence, which is why the test
vectors are fetched and not vendored. The same holds for the protobuf file,
the runner and the scenarios.

## Decision

1. **The client is not the library.** It is a rebar3 project of its own in
   `interop/mlswg/`, with an application `fuin_harness` that depends on fuin
   and on grpcbox. It is not published and nothing in `src/` knows of it. The
   rule of ADR 0001 stands for the library.
2. **Its dependencies are pinned, its build tools less so.** grpcbox and what
   it pulls in are locked with their hashes in `interop/mlswg/rebar.lock`.
   The protobuf code is generated at build by `grpcbox_plugin` and gpb, both
   pinned by version. rebar3 locks no plugin, so the four small libraries the
   plugin also asks for float within its ranges, as the plugins of the
   library do. All of it runs on the host, as those do. `fuin` itself comes
   from the repository and never from Hex: the build stops if the link to it
   is missing.
3. **Nothing of the working group's is in this repository.** `fetch.sh` takes
   the protobuf file, the runner and three scenario files at the commit the
   vectors are pinned to, and checks each against a hash. The generated code
   is not committed either. The Go module file and its checksums are our own:
   the one in that repository does not build as it stands.
4. **The runner is someone else's code and runs like it.** It is built in a
   container from a Go image pinned by digest, and runs with a read-only
   root, no capabilities, and a network that holds fuin and has no way out.
   fuin runs beside it in the same kind of container. The host gives the
   runner its scenarios read-only. It reads what the runner prints, up to
   64 MB, as JSON. On a failure it shows what the runner and fuin logged,
   with everything but printable ASCII taken out. It reads no file that a
   container can write. The compiler for the protobuf file in the build
   container is whatever Alpine ships for the pinned image.
5. **What fuin refuses is answered as unimplemented.** External commits and
   the GroupInfo for them, ReInit, branching, and proposals from outside the
   group, as [ADR 0003](0003-group-scope.md) lists them. The scenario files
   that need one of these are not fetched: `branch`, `external_join`,
   `external_proposals`, `reinit`, and `deep_random`, which is one scenario
   with external commits in it.
6. **A scenario that is left out is left out by name.** `scenarios.escript`
   holds the list, with the reason, and prints it on every run. A name in the
   list that the scenario file does not have is an error. A run passes only
   if every scenario that is left ran the number of times it should have and
   none failed, so that a runner that ran nothing does not pass.
7. **The client is a caller of the library like any other.** It passes the
   time, so lifetimes are checked. A commit is staged and merged when the
   runner says the commit went through. A proposal that the library leaves
   out of a commit is an error here, since the runner asked for it. Late
   messages are the caller's to deal with: this one keeps the group of the
   epoch before and opens a late application message with it. The runner
   says whether a group's handshake is encrypted, and the client refuses a
   proposal or a commit that comes the other way, so that the runs with the
   handshake encrypted are that.
8. **Secrets stay in.** One process owns every group. An error is the atom
   the library gave, and a crash is reported as the function it happened in.
   The state is taken out of status reports, which does not take it out of a
   stack trace: so no callback of that process can fail with the state as an
   argument, and a call to it that times out does not carry the request on.
   The private keys of a key package are not handed to the runner, though
   the protocol has fields for them: no scenario that is run reads them.
   What the runner prints does hold secrets of the run, PSKs and exported
   secrets among them. They are throwaway, and `run/` is not to be uploaded
   as an artifact all the same.

## Consequences

fuin passes 14 of the working group's 16 scenarios in `welcome_join`,
`application` and `commit`, each on seven suites with the handshake in the
open and encrypted, and one scenario of our own. This is fuin against itself.
It shows that the client is right and that the library works through a real
caller with real processes between the members. It does not show interop.

Stage 9 is done when another implementation answers on the other end. The
run takes more clients by design of the runner, and that is the next step.

The two scenarios left out, `all_together_alice_proposes` and
`all_together_bob_proposes`, name a resumption PSK of an epoch from before
the newest members came in, in a commit that removes those members and adds
others. ADR 0003 refuses both halves of that and says the first is a thing to
loosen if another implementation is found to send it. The working group's
own scenario asks for it. That question is open, and `configs/together.json`
covers the rest of the scenario in the meantime.

The runner pairs clients wrongly when it is given more than one: it indexes
all clients with a position among those that support a suite, and it loses
pairings for scenarios with four or more members. Neither shows with one
client. Both have to be dealt with before a second client is added.
