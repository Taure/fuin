# ADR 0004: The client for the working group's interop harness

Date: 2026-12-17

## Status

Proposed. [ADR 0005](0005-resumption-after-remove.md) changed what point 6
and the Consequences say of the two `all_together` scenarios: they run.
[ADR 0006](0006-external-commits.md) changed point 5 and the Consequences:
`external_join` runs.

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
   the protobuf file, the runner and four scenario files at the commit the
   vectors are pinned to, and checks each against a hash. The generated code
   is not committed either. The Go module file and its checksums are our own:
   the one in that repository does not build as it stands.
4. **The runner is someone else's code and runs like it.** It is built in a
   container from a Go image pinned by digest, and runs with a read-only
   root, no capabilities, and a network that holds the containers of the run
   and has no way out.
   fuin runs beside it in the same kind of container. The host gives the
   runner its scenarios read-only. It reads what the runner prints, up to
   64 MB, as JSON. On a failure it shows what the runner and fuin logged,
   with everything but printable ASCII taken out. It reads no file that a
   container can write. The compiler for the protobuf file in the build
   container is whatever Alpine ships for the pinned image.
5. **What fuin refuses is answered as unimplemented.** ReInit, branching,
   and proposals from outside the group, as
   [ADR 0003](0003-group-scope.md) lists them. The scenario files that need
   one of these are not fetched: `branch`, `external_proposals` and `reinit`.
6. **No scenario of a file that is fetched is left out.** Two script what
   fuin refuses to do. `scenarios.escript` names them, with the members who
   do it, and they run from a file of their own. A run of one must end with
   the refusal, `psk`, if fuin is one of those members, and must pass if it
   is none of them. A name in the list that no scenario file has is an
   error. Every scenario must run the number of times it should, so that a
   runner that ran nothing does not pass, and the runner must end the way
   its runs did.
7. **The client is a caller of the library like any other.** It passes the
   time, so lifetimes are checked. A commit is staged and merged when the
   runner says the commit went through. A proposal that the library leaves
   out of a commit is an error here, since the runner asked for it. Late
   messages are the caller's to deal with: this one keeps the group of the
   epoch before and opens a late application message with it. It takes
   every commit from someone who comes in with it, having no one to ask who
   may. The runner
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
   What the runner prints of a run that stopped does hold secrets of the
   run, PSKs and exported secrets among them. They are throwaway, and `run/` is not to be uploaded
   as an artifact all the same.

9. **Another implementation is a container of its own.** `run.sh openmls`
   builds OpenMLS's interop client, and `run.sh mls-rs` the one of mls-rs,
   from a commit that its file in `peers/` names, with no file of the host
   in the build but a lock file. mls-rs keeps none, so the one it is built
   against was made here at that commit and is in the repository.
   Compiling runs code of every crate that is depended on, so the sources
   are fetched with network access and compiled without. It runs like the
   runner: read-only root, no capabilities, the same sealed network. The
   runner then hands the members of each scenario to the two clients in
   every way, on the suites the other one has, but for point 11. The check
   knows from the scenario how many runs there must be, that no two of them
   may be the same, and how many must have both clients, so a runner that
   paired nothing, or lost pairings, does not pass. It is a module of the client,
   `fuin_harness_runs`, with tests. A run counts as someone else's only when
   every member is named and none is fuin. Its failure is told apart in what
   is printed, and fails the run all the same, since the runner says so.
10. **Two faults of the runner are fixed where it is built.** Given more than
    one client it loses pairings for scenarios of four members or more, and
    it looks a client up by its place among those that support a suite. Each
    is one line, changed with `sed` in `Dockerfile.runner`, and the build
    fails if the line is not there to change.
11. **One scenario runs one way.** `deep_random` has 841 members, and every
    way to hand them to two clients is more runs than there is time for. The
    runner has a mode for it, `-random`: it draws one way for each suite and
    each handshake. `run.sh` runs the file that way and no other, and the
    check then asks for two runs a suite, one for each handshake, each with
    both clients in the group when there are two. That last holds by chance,
    and only for many members: the check takes no scenario of fewer than 64
    to be drawn. One more line of the runner is changed where
    it is built: in that mode it keeps no record of the calls it made. It
    prints the record with the results, some 50 MB a run, and holds all of
    them until the end, which is past both what the host reads and the
    memory the container gets. The draw is the runner's and it takes no
    seed, so two runs of `run.sh` do not hand the members out alike, and a
    failure may not come back. It is a finding until it is explained, and
    not one to run again until it passes. The result names who got which
    member, and the next run removes it.
12. **A run is held to its suite.** The check is told which suites the
    runner was asked for. A run on another fails, and so does a suite with
    more or fewer runs than its share. The count alone did not show it: two
    runs that both said suite 5 passed for suite 2.
13. **The record of the calls is printed for a run that stopped.** The
    runner keeps every call of a run and prints them all with the results.
    Nothing here reads them, and against mls-rs they made the result of one
    scenario file 63 MB, under the limit by one more scenario. One more
    line of the runner is changed where it is built: it prints the record
    of a run that stopped at a step, which is where it is of use, and of no
    other. The largest result is then under 1 MB against itself and under
    8 MB against mls-rs. The host still reads 64 MB: were most runs of a
    file to stop, their records are what is wanted, and they come to that.
    Of the failures the check finds it prints the first hundred.
14. **A pull request runs `deep_random` on one suite.** It is most of the
    time of a run, and what it shows is how a large tree is kept, which
    does not hang on the suite. `run.sh` takes a number and runs the
    scenario on the suite at that place among those of the run, counted
    round, and three on from there against mls-rs, so that the two runs
    of seven suites take two of them. CI gives it the number of the run for
    a pull request: the suite changes from run to run and stays for a run
    that is made again. It gives it nothing on `main` and for a run by
    hand, where the scenario runs on every suite. A fault that shows on one
    suite only may so reach `main` before it is seen. It is seen there, on
    the push, and the release of that merge does not wait for it.

## Consequences

fuin passes 20 of the working group's 22 scenarios, 19 in `welcome_join`,
`application`, `commit` and `external_join` and the one in `deep_random`,
and one scenario of our own. In the other two it refuses a part.

- Against itself: on seven suites, with the handshake in the open and
  encrypted. 280 runs pass, and 28 of the other two end with the refusal.
- Against OpenMLS, at commit `3f6a474`: on suites 1, 2 and 3, which are the
  ones its client has. Of the 19 scenarios and our own, 2496 runs, 2256 of
  them with both implementations in the group, the rest with one alone.
  Every one passes, with either side creating the group, committing,
  proposing, joining and coming in from outside. Of the other two, 768
  runs: 288 pass and 480 end with the refusal.
- Against mls-rs, at commit `fda695b`: on all seven suites. Of the 19
  scenarios and our own, 5824 runs, 5264 of them with both implementations
  in the group, and every one passes. Of the other two, 1792 runs: 672 pass
  and 1120 end with the refusal.

`deep_random` passes the one way the runner draws, on every suite: 14 runs
against itself, 6 with OpenMLS and 14 with mls-rs, about half the members
fuin in each of the last two. They are not in the counts above.

That is live interop through the working group's harness, with two other
implementations, on every suite with one of them. It is what stage 9 of
ADR 0001 asks for.

The other two, `all_together_alice_proposes` and
`all_together_bob_proposes`, name a resumption PSK of an epoch from before
the newest members came in, in a commit that removes those members and adds
others. ADR 0003 refused that on both sides and said it is a thing to loosen
if another implementation is found to send it. One was: OpenMLS proposes it,
commits it and takes it from itself, and fuin refused the commit with `psk`
in every run where OpenMLS committed and fuin received. Since ADR 0005 fuin
follows that commit. It still does not propose that PSK on its own, or
commit it along with an Add, so a run in which fuin is the one to do either
ends with `psk`. `configs/together.json` covers the rest of what the two
scenarios do, with fuin in every place.
