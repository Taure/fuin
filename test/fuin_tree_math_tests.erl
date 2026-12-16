-module(fuin_tree_math_tests).

-include_lib("eunit/include/eunit.hrl").

-import(fuin_vectors, [int/2, list/2]).

vector_test_() ->
    [
        {integer_to_list(int(V, ~"n_leaves")), ?_test(tree(V))}
     || V <- fuin_vectors:load("tree-math")
    ].

tree(V) ->
    Leaves = int(V, ~"n_leaves"),
    Width = fuin_tree_math:node_width(Leaves),
    Root = fuin_tree_math:root(Leaves),
    Nodes = lists:seq(0, Width - 1),
    ?assertEqual(int(V, ~"n_nodes"), Width),
    ?assertEqual(int(V, ~"root"), Root),
    ?assertEqual(list(V, ~"left"), [left(X) || X <- Nodes]),
    ?assertEqual(list(V, ~"right"), [right(X) || X <- Nodes]),
    ?assertEqual(list(V, ~"parent"), [parent(X, Leaves, Root) || X <- Nodes]),
    ?assertEqual(list(V, ~"sibling"), [sibling(X, Leaves, Root) || X <- Nodes]).

left(X) ->
    case fuin_tree_math:level(X) of
        0 -> null;
        _ -> fuin_tree_math:left(X)
    end.

right(X) ->
    case fuin_tree_math:level(X) of
        0 -> null;
        _ -> fuin_tree_math:right(X)
    end.

parent(Root, _, Root) -> null;
parent(X, Leaves, _) -> fuin_tree_math:parent(X, Leaves).

sibling(Root, _, Root) -> null;
sibling(X, Leaves, _) -> fuin_tree_math:sibling(X, Leaves).

level_test() ->
    ?assertEqual(
        [0, 1, 0, 2, 0, 1, 0, 3, 0, 1, 0, 2, 0, 1, 0],
        [fuin_tree_math:level(X) || X <- lists:seq(0, 14)]
    ).

width_test() ->
    ?assertEqual(1, fuin_tree_math:node_width(1)),
    ?assertEqual(5, fuin_tree_math:node_width(3)),
    ?assertError(function_clause, fuin_tree_math:node_width(0)).

uneven_root_test() ->
    ?assertEqual([0, 1, 3, 3, 7, 7, 7, 7, 15], [fuin_tree_math:root(N) || N <- lists:seq(1, 9)]).

no_answer_test() ->
    ?assertError(function_clause, fuin_tree_math:root(0)),
    ?assertError(function_clause, fuin_tree_math:left(4)),
    ?assertError(function_clause, fuin_tree_math:right(4)),
    ?assertError({badmatch, true}, fuin_tree_math:parent(7, 8)),
    ?assertError({badmatch, true}, fuin_tree_math:sibling(7, 8)),
    ?assertError({badmatch, true}, fuin_tree_math:parent(0, 1)).
