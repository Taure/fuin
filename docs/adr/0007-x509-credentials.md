# ADR 0007: X.509 credentials are carried, not opened

Date: 2026-12-17

## Status

Proposed. Takes the X.509 credential out of point 3 of
[ADR 0003](0003-group-scope.md). Point 4 of that ADR stands, and this builds
on it.

## Context

RFC 9420 section 5.3 has two kinds of credential. A basic one is a name. An
X.509 one is a chain of certificates, the member's own first, and the public
key of that first certificate is the signature key of the member's leaf.

Section 5.3.1 gives the judging of a credential to the application: that what
it names is bound to the signature key, and that it names whom the
application expects. ADR 0003 says the same of a basic credential and refused
the other kind. A deployment that names its members by certificate could not
use fuin, and a fuin member could not be in a group with one that does.

To read a public key out of a certificate takes an ASN.1 decoder. `crypto`
has none. `public_key` has one, and is OTP, but this library takes `crypto`
and nothing else. A decoder of our own is code of the kind this library does
not write.

## Decision

1. **A leaf may hold an X.509 credential.** A chain of one to 16
   certificates, none of them empty. Nothing else about it is looked at. The
   RFC sets no length. 16 is what a chain of a real authority stays well
   under, and without a bound a leaf of a megabyte on the wire takes tens of
   megabytes in the state of every member.
2. **The library opens no certificate.** Whether the chain holds, whether a
   certificate has run out or been revoked, whom it names, and whether the
   first one holds the signature key of the leaf: all of it is the caller's,
   as the tie between a name and a key is the caller's for a basic
   credential. `members/1` and `entering/1` hand over the leaf nodes. The
   README shows the check of the key with `public_key`, and a test runs that
   code for the five signature schemes.
3. **Every member lists the credential type of every member.** Section 7.3,
   held wherever a leaf comes in or changes: a Welcome, a GroupInfo, an Add,
   an Update, the leaf of a path, a commit from outside. The reason is
   `credential`. With one type this held by itself. A commit made here
   leaves out a proposal that waits and would break it, and takes the others.
   It goes through them in order, Updates before Adds, and holds each
   against those it took before: the first to come is the one that stays.
4. **A client says which types it can judge.** `fuin_key_package:new/4` is as
   it was: a basic credential, and a leaf that lists basic and nothing else.
   `new/5` takes the credential whole and the types to list. A caller that
   never lists X.509 never has a member with a certificate in its group:
   point 3 refuses the Add, on every side. To list a type is to say the
   caller judges it.
5. **A credential stays through an Update and a commit made here.** A member
   with a new certificate comes in again in place of its own leaf,
   [ADR 0006](0006-external-commits.md). An Update or a path from someone
   else that changes a credential is taken if point 3 holds, and the caller
   looks at `members/1` after every commit, as before. Whether the new
   credential may follow the old one, section 5.3.1, is part of that look.
6. **The caller sees what waits and can leave it out.** `proposals/1` gives
   the proposals that wait, and `commit/2` takes `leave`, the references of
   those to leave out. Without it a commit made here took an Add that
   another member proposed before the caller could look at its credential,
   and the caller could only throw the commit away and not commit at all
   while the proposal waited. That held for a basic credential too.

## Consequences

A caller that lists X.509 and does not check the key of the first certificate
takes any chain from anyone: whoever holds a signature key can show the
certificates of someone else. That is the same failure as a basic name taken
on trust, and it looks like more than it is. The docs say so where the option
is.

The working group's vectors and its interop harness hold no X.509
credential, so neither shows the wire form, and OpenMLS and mls-rs have not
read one from fuin. ts-mls has, on all seven suites: `interop/ts-mls` runs
groups whose members hold certificates under a root made for the run, one
of them with a member who holds a basic credential beside them. Each side
checks that the first certificate of a credential is signed by that root and
holds the signature key of the leaf. Who a certificate names, revocation and
longer chains are not tried.

A new certificate costs a commit from outside. An Update that brings a new
credential can be added to `propose/3` and `commit/2` without changing the
state.

A credential of any other type is still not decoded: a message that holds
one is refused whole, so a group with such a member cannot be joined.

The check of the key in the README does not look at the algorithm of the
certificate. A certificate for an X25519 key passes for an Ed25519 key of
the same bytes, which whoever shows it must still hold the private half of.
The README says when to check it.

Proposals from outside the group, ReInit and branching are refused as before.
