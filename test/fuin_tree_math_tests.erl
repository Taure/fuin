-module(fuin_tree_math_tests).

-include_lib("eunit/include/eunit.hrl").

vector_test_() ->
    [
        {integer_to_list(fuin_vectors:int(V, ~"n_leaves")), ?_test(tree(V))}
     || V <- fuin_vectors:load("tree-math")
    ].

tree(V) ->
    Leaves = fuin_vectors:int(V, ~"n_leaves"),
    Width = fuin_tree_math:node_width(Leaves),
    Root = fuin_tree_math:root(Leaves),
    Nodes = lists:seq(0, Width - 1),
    ?assertEqual(fuin_vectors:int(V, ~"n_nodes"), Width),
    ?assertEqual(fuin_vectors:int(V, ~"root"), Root),
    ?assertEqual(fuin_vectors:list(V, ~"left"), [left(X) || X <- Nodes]),
    ?assertEqual(fuin_vectors:list(V, ~"right"), [right(X) || X <- Nodes]),
    ?assertEqual(fuin_vectors:list(V, ~"parent"), [parent(X, Leaves, Root) || X <- Nodes]),
    ?assertEqual(fuin_vectors:list(V, ~"sibling"), [sibling(X, Leaves, Root) || X <- Nodes]).

left(X) when X band 1 =:= 0 -> null;
left(X) -> fuin_tree_math:left(X).

right(X) when X band 1 =:= 0 -> null;
right(X) -> fuin_tree_math:right(X).

parent(Root, _, Root) -> null;
parent(X, Leaves, _) -> fuin_tree_math:parent(X, Leaves).

sibling(Root, _, Root) -> null;
sibling(X, Leaves, _) -> fuin_tree_math:sibling(X, Leaves).

level_test() ->
    ?assertEqual(
        [0, 1, 0, 2, 0, 1, 0, 3, 0, 1, 0, 2, 0, 1, 0],
        [fuin_tree_math:level(X) || X <- lists:seq(0, 14)]
    ),
    ?assertError(function_clause, fuin_tree_math:level(-1)).

in_tree_test() ->
    ?assertEqual(
        [false, true, true, true, true, true, true, true, false],
        [fuin_tree_math:in_tree(X, 4) || X <- lists:seq(-1, 7)]
    ),
    ?assert(fuin_tree_math:in_tree(0, 1)),
    ?assertNot(fuin_tree_math:in_tree(1, 1)),
    ?assertNot(fuin_tree_math:in_tree(0, 0)),
    ?assertNot(fuin_tree_math:in_tree(0, 3)),
    ?assertNot(fuin_tree_math:in_tree(0, -4)).

full_tree_test_() ->
    [
        [
            ?_assertError(function_clause, fuin_tree_math:node_width(Leaves)),
            ?_assertError(function_clause, fuin_tree_math:root(Leaves)),
            ?_assertError(function_clause, fuin_tree_math:parent(0, Leaves)),
            ?_assertError(function_clause, fuin_tree_math:sibling(0, Leaves))
        ]
     || Leaves <- [-2, 0, 3, 5, 6, 7]
    ].

no_answer_test() ->
    ?assertError(function_clause, fuin_tree_math:left(4)),
    ?assertError(function_clause, fuin_tree_math:right(4)),
    ?assertError(function_clause, fuin_tree_math:parent(7, 8)),
    ?assertError(function_clause, fuin_tree_math:sibling(7, 8)),
    ?assertError(function_clause, fuin_tree_math:parent(0, 1)).

outside_test() ->
    ?assertError(function_clause, fuin_tree_math:left(-1)),
    ?assertError(function_clause, fuin_tree_math:right(-1)),
    ?assertError(function_clause, fuin_tree_math:parent(7, 4)),
    ?assertError(function_clause, fuin_tree_math:parent(8, 4)),
    ?assertError(function_clause, fuin_tree_math:parent(100, 2)),
    ?assertError(function_clause, fuin_tree_math:parent(-1, 4)),
    ?assertError(function_clause, fuin_tree_math:sibling(8, 4)),
    ?assertEqual(5, fuin_tree_math:parent(6, 4)).

direct_path_test_() ->
    [
        ?_assertEqual(climb(X, Leaves, 8), fuin_tree_math:direct_path(X, Leaves))
     || Leaves <- [1, 2, 4, 8, 16, 64], X <- lists:seq(0, 2 * Leaves - 2)
    ].

climb(X, Leaves, _) when X =:= Leaves - 1 -> [];
climb(X, Leaves, Steps) when Steps > 0 ->
    Parent = fuin_tree_math:parent(X, Leaves),
    [Parent | climb(Parent, Leaves, Steps - 1)].

direct_path_outside_test() ->
    ?assertEqual([1, 3], fuin_tree_math:direct_path(0, 4)),
    ?assertEqual([], fuin_tree_math:direct_path(3, 4)),
    ?assertError(function_clause, fuin_tree_math:direct_path(7, 4)),
    ?assertError(function_clause, fuin_tree_math:direct_path(8, 4)),
    ?assertEqual([9, 11, 7], fuin_tree_math:direct_path(8, 8)),
    ?assertEqual([13, 11, 7], fuin_tree_math:direct_path(14, 8)),
    ?assertError(function_clause, fuin_tree_math:direct_path(15, 8)),
    ?assertError(function_clause, fuin_tree_math:direct_path(-1, 4)),
    ?assertError(function_clause, fuin_tree_math:direct_path(0, 3)).
