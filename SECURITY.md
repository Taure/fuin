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

You will get an answer in the advisory thread. A fix is released as a new
patch version, and the advisory is published with it.

## Supported versions

The latest release gets security fixes.

## What counts

These are vulnerabilities:

- something that is taken and should not be: a message, a commit, a
  Welcome, a GroupInfo, a key package or a tree that RFC 9420 says to
  refuse;
- someone who reads or forges what they should not: a secret of an epoch
  they are not in, a message under another member's name, a key used twice;
- input that costs memory or time far out of proportion to its size, or
  that makes a call fail with anything but `{error, Reason}`;
- a secret in an error term, an exception or a stack trace.

These are known limits, and an issue or a pull request is the place for
them:

- what [The caller's part](guides/the-callers-part.md) leaves to the
  application: who a member is, the order of messages, the time, and how a
  group is stored;
- memory that is not wiped, see
  [ADR 0002](docs/adr/0002-secret-handling.md);
- anybody who can already run code on the node or read its memory.
