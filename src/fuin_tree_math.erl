-module(fuin_tree_math).
-moduledoc """
Index arithmetic for the array form of a ratchet tree, RFC 9420 appendix C.

Leaves sit at even indices and parents at odd ones. A ratchet tree is always
full, so the leaf count is a power of two.

Every function is partial. It fails with `function_clause` when the leaf count
is not a power of two, when the node is outside the tree, or when the node has
no answer: a leaf has no children, the root has no parent and no sibling. It
never returns an index outside the tree. A caller holding an index taken from
a message checks it with `in_tree/2` first.
""".

-export([
    in_tree/2,
    level/1,
    node_width/1,
    root/1,
    left/1,
    right/1,
    parent/2,
    sibling/2,
    direct_path/2,
    below/2
]).

-export_type([index/0]).

-doc """
The index of a node in the array form of a tree: leaves at even indices,
parents at odd ones.
""".
-type index() :: non_neg_integer().

-define(FULL(Leaves),
    (is_integer(Leaves) andalso Leaves > 0 andalso Leaves band (Leaves - 1) =:= 0)
).
-define(INSIDE(X, Leaves),
    (?FULL(Leaves) andalso is_integer(X) andalso X >= 0 andalso X < 2 * Leaves - 1)
).

-doc "Whether a node index is inside the tree with this many leaves.".
-spec in_tree(integer(), integer()) -> boolean().
in_tree(X, Leaves) -> ?INSIDE(X, Leaves).

-doc """
Leaves are level 0, their parents level 1, and so on up.

```erlang
1> fuin_tree_math:level(6).
0
2> fuin_tree_math:level(7).
3
```
""".
-spec level(index()) -> non_neg_integer().
level(X) when is_integer(X), X >= 0 ->
    %% The trailing one bits of X are the trailing zero bits of X + 1.
    log2((X + 1) band -(X + 1)).

-doc "The number of nodes in the tree.".
-spec node_width(pos_integer()) -> pos_integer().
node_width(Leaves) when ?FULL(Leaves) -> 2 * Leaves - 1.

-doc """
The index of the root of a tree with that many leaves.

```erlang
1> fuin_tree_math:root(8).
7
```
""".
-spec root(pos_integer()) -> index().
root(Leaves) when ?FULL(Leaves) -> Leaves - 1.

-doc "Fails for a leaf.".
-spec left(index()) -> index().
left(X) when X band 1 =:= 1 ->
    X bxor (1 bsl (level(X) - 1)).

-doc "Fails for a leaf.".
-spec right(index()) -> index().
right(X) when X band 1 =:= 1 ->
    X bxor (3 bsl (level(X) - 1)).

-doc "Fails for the root and for a node outside the tree.".
-spec parent(index(), pos_integer()) -> index().
parent(X, Leaves) when ?INSIDE(X, Leaves), X =/= Leaves - 1 ->
    K = level(X),
    B = (X bsr (K + 1)) band 1,
    (X bor (1 bsl K)) bxor (B bsl (K + 1)).

-doc "Fails for the root and for a node outside the tree.".
-spec sibling(index(), pos_integer()) -> index().
sibling(X, Leaves) ->
    case parent(X, Leaves) of
        P when X < P -> right(P);
        P -> left(P)
    end.

-doc """
The ancestors of a node, nearest first, ending at the root. Fails for a node
outside the tree.

```erlang
1> fuin_tree_math:direct_path(0, 8).
[1,3,7]
2> fuin_tree_math:direct_path(7, 8).
[]
```
""".
-spec direct_path(index(), pos_integer()) -> [index()].
direct_path(X, Leaves) when ?INSIDE(X, Leaves) ->
    %% The ancestor at level K has the low K bits set and bit K clear.
    [
        (X bor ((1 bsl K) - 1)) band bnot (1 bsl K)
     || K <- lists:seq(level(X) + 1, level(Leaves - 1))
    ].

log2(X) ->
    length(integer_to_list(X, 2)) - 1.

-doc "Whether a node is `Above` or in the subtree under it.".
-spec below(index(), index()) -> boolean().
below(Index, Above) ->
    Span = (1 bsl level(Above)) - 1,
    Index >= Above - Span andalso Index =< Above + Span.
