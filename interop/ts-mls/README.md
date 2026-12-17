# fuin against ts-mls

The test vectors show that fuin reads what the RFC says. This shows that
another implementation reads what fuin writes.

fuin and [ts-mls](https://github.com/LukaJCB/ts-mls) each run half of one
scenario and swap real messages through a shared directory. After every commit
both sides compare the epoch authenticator.

- fuin creates a group and ts-mls joins from the Welcome. Then application
  messages both ways, commits from both sides as PublicMessage and
  PrivateMessage, an add, a remove, an update by reference and an external
  pre-shared key.
- ts-mls creates a group and fuin joins from the Welcome. Then application
  messages and one commit each way.

```sh
interop/ts-mls/run.sh        # all seven cipher suites
interop/ts-mls/run.sh 1 5    # some of them
```

It needs Docker. ts-mls and its dependencies are pinned in
`package-lock.json` and installed with install scripts off. They run in a
container with no network, the directory mounted read-only. The logs of each
run are in `run/<suite>/`.

This is not the working group's interop harness, which is stage 9 of
[ADR 0001](../../docs/adr/0001-scope.md) and still open.

## What it found

ts-mls 2.0.0 writes ECDSA signature public keys as compressed points. RFC 9420
section 5.1.1 asks for an uncompressed point and fuin refuses the other form,
so `interop.mjs` rewrites the keys ts-mls generates for suites 2, 5 and 7.
Without that those suites stop at the first key package.
