# fuin

Messaging Layer Security ([RFC 9420](https://www.rfc-editor.org/rfc/rfc9420)) in pure Erlang.

## Status

Pre-alpha. Nothing usable yet, and nothing here has been audited. Do not
protect real traffic with it.

## Design

- A pure library. No processes. Group state is a term, and every operation
  returns a new one.
- OTP `crypto` only. No dependencies and no NIFs.
- Conformance is checked against the MLS working group test vectors.
- The BEAM cannot wipe memory. See
  [ADR 0002](docs/adr/0002-secret-handling.md) for what that means for
  forward secrecy.

Scope and build order are in [ADR 0001](docs/adr/0001-scope.md).

## Tests

```sh
scripts/vectors.sh
rebar3 eunit
```

`scripts/vectors.sh` downloads the test vectors from
[mlswg/mls-implementations](https://github.com/mlswg/mls-implementations) at a
pinned commit into `.vectors/`.

## Licence

Apache-2.0. See [LICENSE](LICENSE).
