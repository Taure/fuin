-module(fuin_tree_math).
-moduledoc """
Index arithmetic for the array form of a ratchet tree, RFC 9420 appendix C.

Leaves sit at even indices and parents at odd ones. A function given a node
that has no answer, such as the children of a leaf or the parent of the root,
fails rather than returning an index outside the tree.
""".

-export([level/1, node_width/1, root/1, left/1, right/1, parent/2, sibling/2]).

-export_type([index/0]).

-type index() :: non_neg_integer().

-spec level(index()) -> non_neg_integer().
level(X) ->
    %% The trailing one bits of X are the trailing zero bits of X + 1.
    log2((X + 1) band -(X + 1)).

-spec node_width(pos_integer()) -> pos_integer().
node_width(Leaves) when Leaves > 0 -> 2 * Leaves - 1.

-spec root(pos_integer()) -> index().
root(Leaves) ->
    (1 bsl log2(node_width(Leaves))) - 1.

-spec left(index()) -> index().
left(X) when X band 1 =:= 1 ->
    X bxor (1 bsl (level(X) - 1)).

-spec right(index()) -> index().
right(X) when X band 1 =:= 1 ->
    X bxor (3 bsl (level(X) - 1)).

-spec parent(index(), pos_integer()) -> index().
parent(X, Leaves) ->
    false = X =:= root(Leaves),
    K = level(X),
    B = (X bsr (K + 1)) band 1,
    (X bor (1 bsl K)) bxor (B bsl (K + 1)).

-spec sibling(index(), pos_integer()) -> index().
sibling(X, Leaves) ->
    case parent(X, Leaves) of
        P when X < P -> right(P);
        P -> left(P)
    end.

log2(X) ->
    length(integer_to_list(X, 2)) - 1.
