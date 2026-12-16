-module(fuin_secret_tree_tests).

-include_lib("eunit/include/eunit.hrl").

vector_test_() ->
    [
        {
            lists:flatten(
                io_lib:format("~p ~p", [
                    fuin_vectors:int(V, ~"cipher_suite"), length(fuin_vectors:list(V, ~"leaves"))
                ])
            ),
            [?_test(receiving(V)), ?_test(sending(V))]
        }
     || V <- fuin_vectors:load("secret-tree")
    ].

receiving(V) ->
    Leaves = fuin_vectors:list(V, ~"leaves"),
    Tree = fuin_secret_tree:new(
        fuin_vectors:suite(V), length(Leaves), fuin_vectors:hex(V, ~"encryption_secret")
    ),
    leaves(Tree, lists:enumerate(0, Leaves)).

leaves(_, []) ->
    ok;
leaves(Tree, [{Leaf, Generations} | Rest]) ->
    leaves(generations(Tree, Leaf, Generations), Rest).

generations(Tree, _, []) ->
    Tree;
generations(Tree, Leaf, [G | Rest]) ->
    Generation = fuin_vectors:int(G, ~"generation"),
    {ok, HandshakeKey, HandshakeNonce, Tree1} =
        fuin_secret_tree:take(Tree, Leaf, handshake, Generation),
    {ok, ApplicationKey, ApplicationNonce, Tree2} =
        fuin_secret_tree:take(Tree1, Leaf, application, Generation),
    ?assertEqual(fuin_vectors:hex(G, ~"handshake_key"), HandshakeKey),
    ?assertEqual(fuin_vectors:hex(G, ~"handshake_nonce"), HandshakeNonce),
    ?assertEqual(fuin_vectors:hex(G, ~"application_key"), ApplicationKey),
    ?assertEqual(fuin_vectors:hex(G, ~"application_nonce"), ApplicationNonce),
    ?assertEqual({error, used}, fuin_secret_tree:take(Tree2, Leaf, handshake, Generation)),
    ?assertEqual({error, used}, fuin_secret_tree:take(Tree2, Leaf, application, Generation)),
    generations(Tree2, Leaf, Rest).

sending(V) ->
    Leaves = fuin_vectors:list(V, ~"leaves"),
    Leaf = length(Leaves) - 1,
    Tree = fuin_secret_tree:new(
        fuin_vectors:suite(V), length(Leaves), fuin_vectors:hex(V, ~"encryption_secret")
    ),
    [G | _] = [
        E
     || E <- entries(lists:last(Leaves)), fuin_vectors:int(E, ~"generation") =:= 0
    ],
    {ok, 0, HandshakeKey, HandshakeNonce, Tree1} = fuin_secret_tree:next(Tree, Leaf, handshake),
    {ok, 0, ApplicationKey, ApplicationNonce, _} = fuin_secret_tree:next(Tree1, Leaf, application),
    ?assertEqual(fuin_vectors:hex(G, ~"handshake_key"), HandshakeKey),
    ?assertEqual(fuin_vectors:hex(G, ~"handshake_nonce"), HandshakeNonce),
    ?assertEqual(fuin_vectors:hex(G, ~"application_key"), ApplicationKey),
    ?assertEqual(fuin_vectors:hex(G, ~"application_nonce"), ApplicationNonce).

entries(Entries) when is_list(Entries) -> Entries.

window_test() ->
    Tree = tree(4, 3),
    ?assertEqual({error, too_far}, fuin_secret_tree:take(Tree, 0, application, 4)),
    {ok, Key3, Nonce3, Tree1} = fuin_secret_tree:take(Tree, 0, application, 3),
    ?assertEqual({error, too_far}, fuin_secret_tree:take(Tree1, 0, application, 5)),
    {ok, Key4, Nonce4, _} = fuin_secret_tree:take(Tree1, 0, application, 4),
    ?assertNotEqual({Key3, Nonce3}, {Key4, Nonce4}),
    {ok, _, _, Tree2} = fuin_secret_tree:take(Tree1, 0, application, 1),
    {ok, _, _, Tree3} = fuin_secret_tree:take(Tree2, 0, application, 5),
    ?assertEqual({error, too_far}, fuin_secret_tree:take(Tree3, 0, application, 7)),
    {ok, _, _, Tree4} = fuin_secret_tree:take(Tree3, 0, application, 0),
    {ok, _, _, Tree5} = fuin_secret_tree:take(Tree4, 0, application, 2),
    ?assertEqual({error, used}, fuin_secret_tree:take(Tree5, 0, application, 2)),
    ?assertEqual({error, used}, fuin_secret_tree:take(Tree5, 0, application, 5)),
    {ok, _, _, _} = fuin_secret_tree:take(Tree5, 0, application, 8),
    ?assertEqual({error, too_far}, fuin_secret_tree:take(Tree5, 0, application, 9)),
    {ok, _, _, _} = fuin_secret_tree:take(Tree5, 0, application, 4),
    ?assertEqual({error, too_far}, fuin_secret_tree:take(tree(4, 0), 0, application, 1)),
    ?assertMatch({ok, _, _, _}, fuin_secret_tree:take(tree(4, 0), 0, application, 0)).

default_window_test() ->
    {ok, Suite} = fuin_suite:find(1),
    Tree = fuin_secret_tree:new(Suite, 2, binary:copy(<<1>>, 32)),
    ?assertMatch({ok, _, _, _}, fuin_secret_tree:take(Tree, 1, application, 1000)),
    ?assertEqual({error, too_far}, fuin_secret_tree:take(Tree, 1, application, 1001)).

order_test() ->
    Tree = tree(8, 100),
    {ok, Key0, Nonce0, _} = fuin_secret_tree:take(Tree, 5, handshake, 0),
    {ok, Key2, Nonce2, _} = fuin_secret_tree:take(Tree, 5, handshake, 2),
    {ok, Key2, Nonce2, Late} = fuin_secret_tree:take(Tree, 5, handshake, 2),
    ?assertEqual({ok, Key0, Nonce0}, key(fuin_secret_tree:take(Late, 5, handshake, 0))),
    ?assertNotEqual({Key0, Nonce0}, {Key2, Nonce2}),
    {ok, Other, _, _} = fuin_secret_tree:take(Tree, 5, application, 0),
    {ok, Neighbour, _, _} = fuin_secret_tree:take(Tree, 4, handshake, 0),
    ?assertNotEqual(Key0, Other),
    ?assertNotEqual(Key0, Neighbour).

next_test() ->
    Tree = tree(8, 100),
    {ok, 0, Key0, Nonce0, Tree1} = fuin_secret_tree:next(Tree, 7, application),
    {ok, 1, Key1, Nonce1, Tree2} = fuin_secret_tree:next(Tree1, 7, application),
    {ok, 0, _, _, _} = fuin_secret_tree:next(Tree2, 7, handshake),
    {ok, 0, _, _, _} = fuin_secret_tree:next(Tree2, 0, application),
    ?assertEqual({ok, Key0, Nonce0}, key(fuin_secret_tree:take(Tree, 7, application, 0))),
    ?assertEqual({ok, Key1, Nonce1}, key(fuin_secret_tree:take(Tree, 7, application, 1))),
    ?assertEqual({error, used}, fuin_secret_tree:take(Tree2, 7, application, 1)),
    ?assertEqual({error, used}, fuin_secret_tree:take(Tree2, 7, application, 0)).

no_leaf_test() ->
    Tree = tree(4, 100),
    ?assertEqual({error, no_leaf}, fuin_secret_tree:take(Tree, 4, application, 0)),
    ?assertEqual({error, no_leaf}, fuin_secret_tree:take(Tree, -1, application, 0)),
    ?assertEqual({error, no_leaf}, fuin_secret_tree:next(Tree, 4, application)),
    ?assertMatch({ok, _, _, _}, fuin_secret_tree:take(Tree, 3, application, 0)).

single_leaf_test() ->
    Tree = tree(1, 100),
    {ok, 0, Key, Nonce, _} = fuin_secret_tree:next(Tree, 0, handshake),
    ?assertEqual({ok, Key, Nonce}, key(fuin_secret_tree:take(Tree, 0, handshake, 0))),
    ?assertEqual({error, no_leaf}, fuin_secret_tree:next(Tree, 1, handshake)).

sizes_test_() ->
    [
        ?_assertMatch(
            {ok, <<_:Nk/binary>>, <<_:12/binary>>},
            key(fuin_secret_tree:take(tree(Id, 2, 10), 1, application, 3))
        )
     || {Id, Nk} <- [{1, 16}, {3, 32}, {4, 32}, {7, 32}]
    ].

key({ok, Key, Nonce, _}) -> {ok, Key, Nonce}.

tree(Leaves, Window) ->
    tree(1, Leaves, Window).

tree(Id, Leaves, Window) ->
    {ok, Suite} = fuin_suite:find(Id),
    fuin_secret_tree:new(Suite, Leaves, binary:copy(<<Id>>, fuin_suite:nh(Suite)), Window).
