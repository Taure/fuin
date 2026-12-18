# fuin against ts-mls

The test vectors show that fuin reads what the RFC says. This shows that
another implementation reads what fuin writes.

fuin and [ts-mls](https://github.com/LukaJCB/ts-mls) each run half of one
scenario and swap real messages through a shared volume. After every commit
the receiver compares its epoch authenticator with the committer's.

- fuin creates a group and ts-mls joins from the Welcome. Then application
  messages both ways, commits from both sides as PublicMessage and
  PrivateMessage, an add, a remove, an update by reference and an external
  pre-shared key.
- ts-mls creates a group and fuin joins from the Welcome. Then application
  messages and one commit each way.
- Both again with X.509 credentials. fuin's half makes a root for the run
  and signs a certificate for the signature key of each member. A credential
  is that certificate and the root. Neither library opens a certificate, so
  each half checks them: the first certificate is signed by the root, is
  within its dates, and holds the signature key of the leaf, for the
  signature scheme of the suite. fuin's half checks every member in every
  epoch, ts-mls's each credential as it comes in. The group fuin creates
  also takes a member with a basic credential, and refuses a key package
  that does not list X.509.

That is less than a caller has to do. Nothing ties the name in a certificate
to who the member is meant to be, or a new credential to the one before it.
Revocation, longer chains and certificates that run out are not tried.

ts-mls makes no certificates, so its members get their signature keys from
fuin's half through the volume, private key and all. They are keys of the
run and nothing else.

```sh
interop/ts-mls/run.sh        # all seven cipher suites
interop/ts-mls/run.sh 1 5    # some of them
```

It needs Docker. The output of each run is in `run/<suite>/`.

## Containment

ts-mls and its dependencies are code from npm, so nothing of theirs runs on
the host.

- They are pinned in `package-lock.json` and installed with install scripts
  off. That step has network access and runs no package code.
- Both halves run in containers with no network, a read-only root, no
  capabilities, and limits on memory and processes. This directory is mounted
  read-only.
- They meet in a volume that only the two containers mount. The host reads
  the containers' output and never a file from that volume.
- Both images are pinned by digest.

## What it found

ts-mls 2.0.0 writes ECDSA signature public keys as compressed points. RFC 9420
section 5.1.1 asks for an uncompressed point and fuin refuses the other form,
as `{error, signature_key}`.
On suites 2, 5 and 7 the run checks that refusal first, then `interop.mjs`
rewrites the keys ts-mls generates so the rest of the scenario can run. The
rewrite fails loudly once ts-mls writes uncompressed keys itself.

This is not the working group's interop harness, which is stage 9 of
[ADR 0001](../../docs/adr/0001-scope.md) and still open.
