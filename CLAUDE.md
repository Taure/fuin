# fuin

Messaging Layer Security (RFC 9420) in pure Erlang.

## Rules

- Read `docs/adr/` first. A later ADR outranks anything written here.
- OTP `crypto` only. No dependencies, no NIFs.
- No processes, ETS, `persistent_term`, process dictionary or application env
  in `src/`. Functions take state and return state.
- Never write a cryptographic primitive. HKDF and HPKE are compositions of
  `crypto` calls, checked against RFC vectors.
- A stage is done when its vector files pass, not before. Never skip a vector
  silently: a feature that is not supported is filtered by name, in the test,
  where it can be read. All seven cipher suites run.
- Secrets never appear in error terms, exceptions or logs. The library does
  not log.
- Compare tags, MACs and hashes with `crypto:hash_equals/2`.
- A function that takes a secret must not fail with `function_clause`: the
  arguments land in the stack trace.
- The type checker reads the tests too. A test that passes a wrong type on
  purpose goes through `apply/3`.
- Every PR runs the Taure gate, with `beam-security-reviewer` as a standing
  step.

## Commands

```sh
scripts/vectors.sh   # once, and after the pinned commit changes
rebar3 eunit
FUIN_FUZZ_ROUNDS=4000 FUIN_FUZZ_SEED=7 rebar3 eunit --module fuin_fuzz_tests
rebar3 fmt
rebar3 xref
rebar3 dialyzer
elp eqwalize-all
```

## Layout

- `src/` the library
- `test/fuin_vectors.erl` loads a vector file by name
- `test/fuin_fuzz_tests.erl` hands damaged input to everything that takes
  input from outside; a pull request runs a little of it and the `Fuzz`
  workflow a lot, every night
- `scripts/vectors.sh` fetches the vectors; the commit is pinned inside it
- `interop/ts-mls/` swaps messages with ts-mls in a container; `run.sh` runs it
- `interop/mlswg/` the client for the working group's interop harness, a
  rebar3 project of its own with dependencies (ADR 0004); `run.sh` runs it
- `docs/adr/` decisions
- `test/fuin_cost_tests.erl` measures the calls of a group as it grows; the
  numbers in `guides/costs.md` are from it
- `guides/` the guides in the docs; `test/fuin_guide_tests.erl` runs their
  code, so change both together
