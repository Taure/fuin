# What a group costs

How long the calls of `fuin_group` take and how large what they make is, as
a group grows. `test/fuin_cost_tests.erl` measures it:

```sh
FUIN_COST_LEAVES=1024,8192 FUIN_COST_SUITES=1,2 rebar3 eunit --module fuin_cost_tests
```

The numbers here are one run each on one core of a laptop, an AMD Ryzen AI 9
HX 370, on OTP 29. They are there to show how the cost grows, not to be
quoted.

## The worst tree

Every group measured here had all its members added by one commit. That is
the worst a tree gets. A commit with a path gives a new secret to each node
from the committer's leaf to the root, encrypted to the nodes beside that
path. A node that has no key yet stands for all the leaves below it, so in a
tree where no parent has a key the first commit encrypts to every other
member, one by one, and the next, from the other side of the tree, to about
half. Each commit with a path fills the nodes on its own path, and the cost
falls toward the logarithm of the size as members commit.

A group that grows a few members at a time never looks like this.

## Suite 1

X25519, Ed25519, AES-128-GCM, SHA-256.

| Call | 128 | 1,024 | 8,192 | 65,536 |
|---|---|---|---|---|
| Commit that adds everyone | 61 ms | 0.49 s | 4.1 s | 35 s |
| Join from the Welcome | 9.8 ms | 80 ms | 0.63 s | 5.5 s |
| First commit with a path | 12 ms | 93 ms | 0.81 s | 7.1 s |
| Handle that commit | 1.3 ms | 7.4 ms | 0.11 s | 1.2 s |
| Second commit with a path | 6.5 ms | 48 ms | 0.43 s | 5.0 s |
| Commit that removes one | 6.2 ms | 49 ms | 0.44 s | 4.1 s |
| GroupInfo | 0.3 ms | 2.1 ms | 20 ms | 0.22 s |
| Enter from a GroupInfo | 15 ms | 0.12 s | 1.0 s | 9.4 s |
| Seal a message | 0.1 ms | 0.2 ms | 0.3 ms | 0.3 ms |
| Open a message | 0.1 ms | 0.1 ms | 0.2 ms | 0.2 ms |

A message costs the same in a group of any size. Everything that reads a
whole tree, a join and an entry, checks the signature of every leaf and
grows in step with the group.

| Size in bytes | 128 | 1,024 | 8,192 | 65,536 |
|---|---|---|---|---|
| Key package | 269 | 269 | 269 | 269 |
| Welcome for everyone | 41,648 | 330,389 | 2,645,857 | 21,223,710 |
| First commit with a path | 11,011 | 84,596 | 672,483 | 5,374,802 |
| Second commit with a path | 5,847 | 42,695 | 336,694 | 2,687,910 |
| GroupInfo with the tree | 22,545 | 175,298 | 1,401,434 | 11,263,203 |
| The group, as `term_to_binary/1` | 49,404 | 384,078 | 3,065,333 | 24,567,949 |
| A message of five bytes | 139 | 139 | 139 | 139 |

A member keeps about 375 bytes for each leaf on this suite. The Welcome
carries the tree, so it is nearly as large as the group. `ratchet_tree =>
false` on `fuin_group:commit/2` leaves the tree out, for a delivery service
that hands it over by itself: see
[Changing a group](changing-a-group.md#the-tree-outside-the-welcome).

## Adding many at once

The commit that adds everyone grows in step with the group: eight times the
members take a little over eight times as long. The work is done for each new
member by itself. The signatures of its key package are checked, and the
secrets of the Welcome are encrypted to it. Adding 65,535 in one commit takes
about half a minute.

## The other suites

At 1,024 and 8,192 members.

| Call | Suite 2, 1,024 | Suite 2, 8,192 | Suite 7, 1,024 | Suite 7, 8,192 |
|---|---|---|---|---|
| Commit that adds everyone | 0.48 s | 4.6 s | 3.7 s | 30 s |
| Join from the Welcome | 68 ms | 0.63 s | 0.46 s | 3.6 s |
| First commit with a path | 0.10 s | 0.86 s | 1.0 s | 8.0 s |
| Handle that commit | 11 ms | 0.12 s | 13 ms | 0.12 s |
| Enter from a GroupInfo | 0.11 s | 1.0 s | 0.97 s | 7.5 s |
| Seal a message | 0.2 ms | 0.3 ms | 0.6 ms | 0.7 ms |
| Welcome for everyone, bytes | 442,303 | 3,539,152 | 623,017 | 4,981,481 |
| The group, bytes | 459,135 | 3,663,720 | 558,169 | 4,450,930 |

Suite 2 is P-256 and costs about what suite 1 does. Suite 7 is P-384, where
a signature or a key agreement costs five to ten times as much. The calls
that sign or encrypt for every member cost six to eleven times what they do
on suite 1. Handling a commit, which does neither for every member, costs
at most twice as much.

## What to take from it

- Set `max_leaves` to what the application expects of a group: see
  [The caller's part](the-callers-part.md#limits). What a stranger can make
  a member do with a Welcome or a GroupInfo is checking a tree of that size.
  It is 65,536 unless set, and by the tables above a Welcome of that size
  costs the one who gets it some five seconds on suite 1.
- After a commit that adds many, the next commits with a path are the
  expensive ones: the first encrypts to every member, the next to about
  half, and the cost falls as members on different branches commit.
- Storing a group after every call writes all of it. At thousands of members
  that is megabytes a message, unless the caller stores less often or stores
  what changed.
