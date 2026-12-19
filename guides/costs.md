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
tree where no parent has a key the first commit encrypts to half the group,
one by one. Each commit with a path fills the nodes on its own path, and the
cost falls toward the logarithm of the size as members commit.

A group that grows a few members at a time never looks like this.

## Suite 1

X25519, Ed25519, AES-128-GCM, SHA-256.

| Call | 128 | 1,024 | 8,192 | 65,536 |
|---|---|---|---|---|
| Commit that adds everyone | 78 ms | 0.73 s | 18 s | 675 s |
| Join from the Welcome | 16 ms | 0.12 s | 0.94 s | 7.4 s |
| First commit with a path | 12 ms | 0.13 s | 1.1 s | 12.7 s |
| Handle that commit | 1.4 ms | 10 ms | 0.17 s | 1.6 s |
| Second commit with a path | | 74 ms | 0.70 s | 6.6 s |
| Commit that removes one | | 91 ms | 0.63 s | 6.8 s |
| GroupInfo | | 2.8 ms | 43 ms | 0.36 s |
| Enter from a GroupInfo | 26 ms | 0.17 s | 1.6 s | 12.3 s |
| Seal a message | 0.1 ms | 0.2 ms | 0.2 ms | 0.2 ms |
| Open a message | 0.1 ms | 0.3 ms | 0.2 ms | 0.2 ms |

A message costs the same in a group of any size. Everything that reads a
whole tree, a join and an entry, checks the signature of every leaf and
grows in step with the group.

| Size in bytes | 128 | 1,024 | 8,192 | 65,536 |
|---|---|---|---|---|
| Key package | 269 | 269 | 269 | 269 |
| Welcome for everyone | 41,648 | 330,389 | 2,645,857 | 21,223,710 |
| First commit with a path | 11,011 | 84,596 | 672,483 | 5,374,802 |
| Second commit with a path | | 42,695 | 336,694 | 2,687,910 |
| GroupInfo with the tree | | 175,298 | 1,401,434 | 11,263,203 |
| The group, as `term_to_binary/1` | 49,401 | 384,078 | 3,065,333 | 24,567,949 |
| A message of five bytes | 139 | 139 | 139 | 139 |

A member keeps about 375 bytes for each leaf on this suite. The Welcome
carries the tree, so it is nearly as large as the group. `ratchet_tree =>
false` on `fuin_group:commit/2` leaves the tree out, for a delivery service
that hands it over by itself: see
[Changing a group](changing-a-group.md#the-tree-outside-the-welcome).

## Adding many at once

The commit that adds everyone does not grow in step with the group: eight
times the members take about 25 times as long at 8,192 and 37 times as long
at 65,536. The secrets of the Welcome are encrypted to each new member by
itself, and each time the whole encrypted GroupInfo, tree and all, is hashed
again as the context of that encryption. At 65,536 members that is 21 MB
hashed 65,535 times.

Until that is done once for all of them, add members in commits of a few
hundred. Adding 1,023 takes under a second.

## The other suites

At 1,024 and 8,192 members.

| Call | Suite 2, 1,024 | Suite 2, 8,192 | Suite 7, 1,024 | Suite 7, 8,192 |
|---|---|---|---|---|
| Commit that adds everyone | 0.96 s | 21 s | 4.2 s | 66 s |
| Join from the Welcome | 96 ms | 0.61 s | 0.47 s | 4.1 s |
| First commit with a path | 0.13 s | 0.92 s | 1.0 s | 10 s |
| Handle that commit | 21 ms | 0.11 s | 15 ms | 0.37 s |
| Enter from a GroupInfo | 0.13 s | 1.2 s | 0.94 s | 9.9 s |
| Seal a message | 0.2 ms | 0.1 ms | 0.6 ms | 0.7 ms |
| Welcome for everyone, bytes | 442,327 | 3,539,169 | 623,011 | 4,981,660 |
| The group, bytes | 459,159 | 3,663,737 | 558,164 | 4,451,107 |

Suite 2 is P-256 and costs about what suite 1 does. Suite 7 is P-384, where
every signature and every key agreement costs five to ten times as much.

## What to take from it

- Set `max_leaves` to what the application expects of a group: see
  [The caller's part](the-callers-part.md#limits). What a stranger can make
  a member do with a Welcome or a GroupInfo is checking a tree of that size.
- A member that has been away a while pays for it once: the first commit
  after many Adds is the expensive one.
- Storing a group after every call writes all of it. At thousands of members
  that is megabytes a message, unless the caller stores less often or stores
  what changed.
