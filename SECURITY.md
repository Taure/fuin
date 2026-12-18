# Security policy

fuin is pre-alpha and has not been audited. Do not protect real traffic with
it. A report is welcome all the same: it is how that changes.

## Reporting a vulnerability

Report it privately through GitHub: on the repository's **Security** tab,
choose **Report a vulnerability**
(<https://github.com/Taure/fuin/security/advisories/new>). Please do not
open a public issue or pull request for it.

Say what you can of: the version, the OTP release and the cipher suite, who
someone has to be (a member, one who was removed, a holder of a GroupInfo,
the delivery service, anyone on the wire), what they gain, and how to
reproduce it. A failing test is the best report there is.

You should get an answer in the advisory thread within seven days. A fix is
released as a new version, and the advisory is published with it, with
credit to you unless you would rather not be named.

An advisory with no fix 90 days after the report is published all the same,
by the maintainer. It says which versions are affected and what to avoid,
and not how to reproduce it. More time can be agreed in the thread.

## Supported versions

The latest release gets security fixes.

This covers the library as it is on Hex. `interop/` and `scripts/` are test
harnesses: a problem there is an issue, unless it reaches a secret of the
repository or of its releases.

## What counts

These are vulnerabilities:

- something that is taken and should not be: a message, a commit, a
  Welcome, a GroupInfo, a key package or a tree that RFC 9420 says to
  refuse;
- someone who reads or forges what they should not: a secret of an epoch
  they are not in, a message under another member's name, a key and nonce
  used twice by a group term that is used once;
- a group that keeps a secret it has used, or one of an epoch it has left,
  after RFC 9420 section 9.2 says to drop it;
- input that costs memory or time beyond what the docs give for it: the
  bounds in the `fuin_decode` module doc, and the work that `max_leaves`,
  `max_proposals` and the 1000 kept keys bound. Or that never returns;
- something from outside, a message, a Welcome, a GroupInfo, a key package
  or bytes, that makes a call raise where it should give `{error, Reason}`,
  and a call that raises anything but a bare `badarg`;
- a secret in an error term, an exception or a stack trace;
- a tag, a MAC or a hash compared in time that depends on its value.

These are known limits, and an issue or a pull request is the place for
them:

- what [The caller's part](guides/the-callers-part.md) leaves to the
  application: who a member is, what the delivery service does, one owner
  for a group, how a group is stored, the time and the limits;
- what the decisions write down and leave open, such as "Written down, not
  fixed" in [ADR 0006](docs/adr/0006-external-commits.md);
- memory that is not wiped, see
  [ADR 0002](docs/adr/0002-secret-handling.md), and anybody who can already
  run code on the node. A group term that still holds a secret it should
  have dropped is a vulnerability all the same: that is what forward
  secrecy is.
