-module(fuin_tree_tests).

-include_lib("eunit/include/eunit.hrl").

validation_test_() ->
    [
        {
            lists:flatten(
                io_lib:format("~p ~p", [
                    fuin_vectors:int(V, ~"cipher_suite"),
                    length(fuin_vectors:list(V, ~"tree_hashes"))
                ])
            ),
            [
                ?_test(resolutions(V)),
                ?_test(hashes(V)),
                ?_assertEqual(
                    ok,
                    fuin_tree:validate(
                        fuin_vectors:suite(V), tree(V, ~"tree"), fuin_vectors:hex(V, ~"group_id")
                    )
                ),
                ?_assertEqual(
                    fuin_vectors:hex(V, ~"tree"),
                    fuin_encode:ratchet_tree(fuin_tree:to_nodes(tree(V, ~"tree")))
                )
            ]
        }
     || V <- fuin_vectors:load("tree-validation")
    ].

tree(V, Key) ->
    {ok, Nodes} = fuin_decode:ratchet_tree(fuin_vectors:hex(V, Key)),
    {ok, Tree} = fuin_tree:from_nodes(Nodes),
    Tree.

resolutions(V) ->
    Tree = tree(V, ~"tree"),
    Expected = fuin_vectors:list(V, ~"resolutions"),
    ?assertEqual(2 * fuin_tree:leaves(Tree) - 1, length(Expected)),
    ?assertEqual(
        Expected,
        [fuin_tree:resolution(Tree, Index) || Index <- lists:seq(0, length(Expected) - 1)]
    ).

hashes(V) ->
    Tree = tree(V, ~"tree"),
    Suite = fuin_vectors:suite(V),
    Expected = [
        binary:decode_hex(Hex)
     || <<Hex/binary>> <:- fuin_vectors:list(V, ~"tree_hashes")
    ],
    ?assertEqual(
        Expected,
        [fuin_tree:hash(Suite, Tree, Index) || Index <- lists:seq(0, length(Expected) - 1)]
    ),
    ?assertEqual(
        pick(fuin_tree_math:root(fuin_tree:leaves(Tree)) + 1, Expected),
        fuin_tree:hash(Suite, Tree)
    ).

operations_test_() ->
    [
        ?_test(operation(V))
     || V <- fuin_vectors:load("tree-operations")
    ].

operation(V) ->
    Suite = fuin_vectors:suite(V),
    Before = tree(V, ~"tree_before"),
    ?assertEqual(fuin_vectors:hex(V, ~"tree_hash_before"), fuin_tree:hash(Suite, Before)),
    {ok, Proposal} = fuin_decode:proposal(fuin_vectors:hex(V, ~"proposal")),
    After = applied(Before, Proposal, fuin_vectors:int(V, ~"proposal_sender")),
    ?assertEqual(
        fuin_vectors:hex(V, ~"tree_after"), fuin_encode:ratchet_tree(fuin_tree:to_nodes(After))
    ),
    ?assertEqual(fuin_vectors:hex(V, ~"tree_hash_after"), fuin_tree:hash(Suite, After)).

applied(Tree, {add, #{leaf_node := Leaf}}, _) ->
    {_, Added} = fuin_tree:add(Tree, Leaf),
    Added;
applied(Tree, {update, Leaf}, Sender) ->
    fuin_tree:update(Tree, Sender, Leaf);
applied(Tree, {remove, Leaf}, _) ->
    fuin_tree:remove(Tree, Leaf).

leaf(Name) ->
    #{
        encryption_key => <<"enc ", Name/binary>>,
        signature_key => <<"sig ", Name/binary>>,
        credential => {basic, Name},
        capabilities => #{
            versions => [1],
            cipher_suites => [1],
            extensions => [],
            proposals => [],
            credentials => [1]
        },
        source => update,
        extensions => [],
        signature => ~"signature"
    }.

parent(Name, Unmerged) ->
    {parent, #{
        encryption_key => <<"enc ", Name/binary>>, parent_hash => <<>>, unmerged_leaves => Unmerged
    }}.

built(Nodes) ->
    {ok, Tree} = fuin_tree:from_nodes(Nodes),
    Tree.

shape_test_() ->
    A = {leaf, leaf(~"a")},
    P = parent(~"p", []),
    [
        ?_assertEqual({error, invalid_tree}, fuin_tree:from_nodes(Nodes))
     || Nodes <- [[], [undefined], [A, undefined], [P], [A, A], [A, P, P], [A, P, A, A]]
    ] ++
        [
            [
                ?_assertEqual(Leaves, fuin_tree:leaves(built(Nodes))),
                ?_assertEqual(Nodes, fuin_tree:to_nodes(built(Nodes)))
            ]
         || {Leaves, Nodes} <- [
                {1, [A]},
                {2, [A, P, A]},
                {2, [A, undefined, A]},
                {2, [A, P]},
                {4, [A, undefined, undefined, P]},
                {4, [A, P, A, undefined, A]},
                {4, [A, P, A, P, A, P, A]},
                {8, [A, P, A, P, A, P, A, P]},
                {8, [A, P, A, P, A, P, A, undefined, A]}
            ]
        ].

limit_test_() ->
    A = {leaf, leaf(~"a")},
    Blank = fun(Count) -> lists:duplicate(Count, undefined) end,
    [
        ?_assertMatch({ok, _}, fuin_tree:from_nodes([A], 1)),
        ?_assertEqual({error, too_large}, fuin_tree:from_nodes([A, undefined, A], 1)),
        ?_assertMatch({ok, _}, fuin_tree:from_nodes([A, undefined, A], 2)),
        ?_assertEqual({error, too_large}, fuin_tree:from_nodes(Blank(3) ++ [A], 2)),
        ?_assertEqual({error, too_large}, fuin_tree:from_nodes(Blank(4), 2)),
        ?_assertEqual({error, invalid_tree}, fuin_tree:from_nodes(Blank(3), 2)),
        ?_assertMatch({ok, _}, fuin_tree:from_nodes(Blank(6) ++ [A], 4)),
        ?_assertEqual({error, too_large}, fuin_tree:from_nodes(Blank(8) ++ [A], 4)),
        ?_assertMatch({ok, _}, fuin_tree:from_nodes(Blank(131070) ++ [A])),
        ?_assertEqual({error, too_large}, fuin_tree:from_nodes(Blank(131072) ++ [A])),
        ?_assertMatch({ok, _}, fuin_tree:from_nodes(Blank(131072) ++ [A], 131072))
    ].

%% A tree keeps no binary that is part of a larger one.
copied_test_() ->
    Padding = binary:copy(<<0>>, 4096),
    Cut = fun(Bytes) ->
        Size = byte_size(Bytes),
        <<Part:Size/binary, _/binary>> = <<Bytes/binary, Padding/binary>>,
        Part
    end,
    Long = binary:copy(~"long ", 20),
    Leaf = (leaf(~"a"))#{
        encryption_key := Cut(<<Long/binary, 1>>),
        signature_key := Cut(<<Long/binary, 2>>),
        credential := {basic, Cut(<<Long/binary, 3>>)},
        source := {commit, Cut(<<Long/binary, 4>>)},
        extensions := [{7, Cut(<<Long/binary, 5>>)}],
        signature := Cut(<<Long/binary, 6>>)
    },
    Chain = (leaf(~"b"))#{credential := {x509, [Cut(<<Long/binary, 7>>), Cut(<<Long/binary, 8>>)]}},
    Parent =
        {parent, #{
            encryption_key => Cut(<<Long/binary, 9>>),
            parent_hash => Cut(<<Long/binary, 10>>),
            unmerged_leaves => []
        }},
    Nodes = [{leaf, Leaf}, Parent, {leaf, Chain}],
    {1, Added} = fuin_tree:add(built([{leaf, leaf(~"c")}]), Leaf),
    Updated = fuin_tree:update(built(Nodes), 1, Leaf#{signature := Cut(<<Long/binary, 11>>)}),
    [
        ?_assert(binary:referenced_byte_size(maps:get(signature, Leaf)) > 4096),
        ?_assertEqual(Nodes, fuin_tree:to_nodes(built(Nodes)))
    ] ++
        [
            ?_assertEqual([], [Each || Each <- binaries(Tree), kept(Each)])
         || Tree <- [built(Nodes), fuin_tree:new(Leaf), Added, Updated]
        ].

kept(Binary) -> binary:referenced_byte_size(Binary) > byte_size(Binary).

binaries(Tree) ->
    lists:append([held(Node) || Node <- fuin_tree:to_nodes(Tree), Node =/= undefined]).

held({parent, #{encryption_key := Key, parent_hash := Hash}}) ->
    [Key, Hash];
held({leaf, Leaf}) ->
    #{
        encryption_key := EncryptionKey,
        signature_key := SignatureKey,
        credential := Credential,
        source := Source,
        extensions := Extensions,
        signature := Signature
    } = Leaf,
    [EncryptionKey, SignatureKey, Signature] ++ inner(Credential) ++ inner(Source) ++
        [Data || {_, Data} <- Extensions].

inner({basic, Identity}) -> [Identity];
inner({x509, Certificates}) -> Certificates;
inner({commit, Hash}) -> [Hash];
inner(_) -> [].

member_test_() ->
    A = leaf(~"a"),
    C = leaf(~"c"),
    Tree = built([{leaf, A}, undefined, undefined, parent(~"p", []), {leaf, C}]),
    [
        ?_assertEqual({ok, A}, fuin_tree:member(Tree, 0)),
        ?_assertEqual({ok, C}, fuin_tree:member(Tree, 2)),
        ?_assertEqual({error, no_member}, fuin_tree:member(Tree, 1)),
        ?_assertEqual({error, no_member}, fuin_tree:member(Tree, 3)),
        ?_assertEqual({error, no_member}, fuin_tree:member(Tree, 4)),
        ?_assertEqual({error, no_member}, fuin_tree:member(Tree, -1)),
        ?_assertEqual([{0, A}, {2, C}], fuin_tree:members(Tree)),
        ?_assertEqual(
            [{Leaf, A} || Leaf <- lists:seq(0, 39)],
            fuin_tree:members(
                built(
                    lists:droplast(lists:append([[{leaf, A}, undefined] || _ <- lists:seq(0, 39)]))
                )
            )
        ),
        ?_assertEqual([{0, A}], fuin_tree:members(fuin_tree:new(A))),
        ?_assertEqual([{leaf, A}], fuin_tree:to_nodes(fuin_tree:new(A))),
        ?_assertEqual(1, fuin_tree:leaves(fuin_tree:new(A)))
    ].

resolution_test_() ->
    A = {leaf, leaf(~"a")},
    Tree = built([A, undefined, A, parent(~"p", [0, 3]), undefined, undefined, A]),
    [
        ?_assertEqual([0], fuin_tree:resolution(Tree, 0)),
        ?_assertEqual([0, 2], fuin_tree:resolution(Tree, 1)),
        ?_assertEqual([3, 0, 6], fuin_tree:resolution(Tree, 3)),
        ?_assertEqual([], fuin_tree:resolution(Tree, 4)),
        ?_assertEqual([6], fuin_tree:resolution(Tree, 5)),
        ?_assertError({badmatch, false}, fuin_tree:resolution(Tree, 7)),
        ?_assertError({badmatch, false}, fuin_tree:resolution(Tree, -1))
    ].

hash_test_() ->
    {ok, Suite} = fuin_suite:find(1),
    A = leaf(~"a"),
    B = leaf(~"b"),
    {parent, Parent} = P = parent(~"p", [1]),
    {parent, Root} = R = parent(~"r", []),
    Tree = built([{leaf, A}, P, {leaf, B}, R]),
    Hash = fun(Input) -> fuin_suite:hash(Suite, Input) end,
    Left = Hash(fuin_encode:leaf_hash_input(0, A)),
    Right = Hash(fuin_encode:leaf_hash_input(1, B)),
    Blank = Hash(fuin_encode:leaf_hash_input(2, undefined)),
    Blanks = Hash(
        fuin_encode:node_hash_input(
            undefined, Blank, Hash(fuin_encode:leaf_hash_input(3, undefined))
        )
    ),
    Half = Hash(fuin_encode:node_hash_input(Parent, Left, Right)),
    [
        ?_assertEqual(Left, fuin_tree:hash(Suite, Tree, 0)),
        ?_assertEqual(Right, fuin_tree:hash(Suite, Tree, 2)),
        ?_assertEqual(Blank, fuin_tree:hash(Suite, Tree, 4)),
        ?_assertEqual(Half, fuin_tree:hash(Suite, Tree, 1)),
        ?_assertEqual(Blanks, fuin_tree:hash(Suite, Tree, 5)),
        ?_assertEqual(
            Hash(fuin_encode:node_hash_input(Root, Half, Blanks)), fuin_tree:hash(Suite, Tree)
        ),
        ?_assertEqual(Left, fuin_tree:hash(Suite, fuin_tree:new(A))),
        ?_assertError({badmatch, false}, fuin_tree:hash(Suite, Tree, 7))
    ].

add_test_() ->
    [A, B, C, D, E] = [leaf(Name) || Name <- [~"a", ~"b", ~"c", ~"d", ~"e"]],
    Two = fuin_tree:add(fuin_tree:new(A), B),
    Paired = built([{leaf, A}, parent(~"p", []), {leaf, B}]),
    Three = fuin_tree:add(Paired, C),
    Rooted = built([{leaf, A}, parent(~"p", []), {leaf, B}, parent(~"r", [3])]),
    Holed = built([
        {leaf, A},
        parent(~"p", [1]),
        undefined,
        parent(~"r", [3]),
        undefined,
        parent(~"q", [3]),
        {leaf, D}
    ]),
    [
        ?_assertEqual({1, built([{leaf, A}, undefined, {leaf, B}])}, Two),
        ?_assertEqual(
            {2, built([{leaf, A}, parent(~"p", []), {leaf, B}, undefined, {leaf, C}])}, Three
        ),
        ?_assertEqual(
            {2, built([{leaf, A}, parent(~"p", []), {leaf, B}, parent(~"r", [2, 3]), {leaf, C}])},
            fuin_tree:add(Rooted, C)
        ),
        ?_assertEqual(
            {1,
                built([
                    {leaf, A},
                    parent(~"p", [1]),
                    {leaf, B},
                    parent(~"r", [1, 3]),
                    undefined,
                    parent(~"q", [3]),
                    {leaf, D}
                ])},
            fuin_tree:add(Holed, B)
        ),
        ?_assertEqual(
            {0, built([{leaf, E}, undefined, {leaf, B}])},
            fuin_tree:add(built([undefined, undefined, {leaf, B}]), E)
        ),
        ?_assertEqual(
            {3,
                built([
                    {leaf, A}, undefined, {leaf, B}, undefined, {leaf, C}, undefined, {leaf, E}
                ])},
            fuin_tree:add(built([{leaf, A}, undefined, {leaf, B}, undefined, {leaf, C}]), E)
        ),
        ?_test(begin
            {1, Tree1} = fuin_tree:add(Holed, B),
            {2, Tree2} = fuin_tree:add(Tree1, C),
            {4, Tree3} = fuin_tree:add(Tree2, E),
            ?assertEqual(8, fuin_tree:leaves(Tree3)),
            ?assertEqual(4, fuin_tree:leaves(Tree2)),
            ?assertEqual(
                [
                    {leaf, A},
                    parent(~"p", [1]),
                    {leaf, B},
                    parent(~"r", [1, 2, 3]),
                    {leaf, C},
                    parent(~"q", [2, 3]),
                    {leaf, D},
                    undefined,
                    {leaf, E}
                ],
                fuin_tree:to_nodes(Tree3)
            )
        end)
    ].

update_test_() ->
    [A, B, C, D] = [leaf(Name) || Name <- [~"a", ~"b", ~"c", ~"d"]],
    Tree = built([
        {leaf, A}, parent(~"p", []), {leaf, B}, parent(~"r", []), {leaf, C}, parent(~"q", [])
    ]),
    [
        ?_assertEqual(
            built([{leaf, A}, undefined, {leaf, D}, undefined, {leaf, C}, parent(~"q", [])]),
            fuin_tree:update(Tree, 1, D)
        ),
        ?_assertEqual(
            built([{leaf, A}, parent(~"p", []), {leaf, B}, undefined, {leaf, D}]),
            fuin_tree:update(Tree, 2, D)
        ),
        ?_assertError(function_clause, fuin_tree:update(Tree, 3, D)),
        ?_assertError(function_clause, fuin_tree:update(Tree, 4, D))
    ].

remove_test_() ->
    [A, B, C] = [leaf(Name) || Name <- [~"a", ~"b", ~"c"]],
    Tree = built([
        {leaf, A}, parent(~"p", []), {leaf, B}, parent(~"r", []), {leaf, C}, parent(~"q", [])
    ]),
    Wide = built([
        {leaf, A},
        parent(~"p", []),
        undefined,
        parent(~"r", []),
        undefined,
        undefined,
        undefined,
        parent(~"t", []),
        {leaf, B}
    ]),
    [
        ?_assertEqual(
            built([{leaf, A}, undefined, undefined, undefined, {leaf, C}, parent(~"q", [])]),
            fuin_tree:remove(Tree, 1)
        ),
        ?_assertEqual(
            built([{leaf, A}, parent(~"p", []), {leaf, B}]),
            fuin_tree:remove(Tree, 2)
        ),
        ?_assertEqual(2, fuin_tree:leaves(fuin_tree:remove(Tree, 2))),
        ?_assertEqual(4, fuin_tree:leaves(fuin_tree:remove(Tree, 1))),
        ?_assertEqual(fuin_tree:new(A), fuin_tree:remove(Wide, 4)),
        ?_assertEqual(8, fuin_tree:leaves(fuin_tree:remove(Wide, 0))),
        ?_assertEqual([], fuin_tree:to_nodes(fuin_tree:remove(fuin_tree:new(A), 0))),
        ?_assertEqual(1, fuin_tree:leaves(fuin_tree:remove(fuin_tree:new(A), 0))),
        ?_assertError(function_clause, fuin_tree:remove(Tree, 3))
    ].

%% Suite 1 from the validation vectors: 2 is eight members with every parent
%% in use, 12 has a leaf that is unmerged at one parent, 13 is the tree of
%% figure 21 in the RFC.
sample(Number) ->
    V = pick(Number + 1, fuin_vectors:load("tree-validation")),
    1 = fuin_vectors:int(V, ~"cipher_suite"),
    {ok, Nodes} = fuin_decode:ratchet_tree(fuin_vectors:hex(V, ~"tree")),
    {Nodes, fuin_vectors:hex(V, ~"group_id")}.

-spec pick(pos_integer(), [T]) -> T.
pick(1, [Item | _]) -> Item;
pick(N, [_ | Rest]) -> pick(N - 1, Rest).

-spec changed(fuin_wire:ratchet_tree(), non_neg_integer(), map()) -> fuin_wire:ratchet_tree().
changed([{leaf, Node} | Rest], 0, Change) -> [{leaf, merged(Node, Change)} | Rest];
changed([{parent, Node} | Rest], 0, Change) -> [{parent, merged(Node, Change)} | Rest];
changed([Node | Rest], Index, Change) -> [Node | changed(Rest, Index - 1, Change)].

-spec merged(map(), map()) -> dynamic().
merged(Node, Change) -> maps:merge(Node, Change).

-spec blanked(fuin_wire:ratchet_tree(), non_neg_integer()) -> fuin_wire:ratchet_tree().
blanked([_ | Rest], 0) -> [undefined | Rest];
blanked([Node | Rest], Index) -> [Node | blanked(Rest, Index - 1)].

checked(Nodes, GroupId) ->
    {ok, Suite} = fuin_suite:find(1),
    fuin_tree:validate(Suite, built(Nodes), GroupId).

signature_test_() ->
    {Nodes, GroupId} = sample(2),
    [
        ?_assertEqual(ok, checked(Nodes, GroupId)),
        ?_assertEqual({error, signature}, checked(Nodes, <<GroupId/binary, 0>>)),
        ?_assertEqual(
            {error, signature_key},
            checked(changed(Nodes, 4, #{signature_key => <<0:256>>}), GroupId)
        ),
        ?_assertEqual(
            {error, signature_key},
            checked(changed(Nodes, 4, #{signature_key => ~"not a key"}), GroupId)
        ),
        ?_assertEqual(
            {error, signature},
            checked(changed(Nodes, 14, #{signature => binary:copy(<<0>>, 64)}), GroupId)
        ),
        ?_assertEqual(
            {error, signature}, checked(changed(Nodes, 4, #{extensions => [{9, <<>>}]}), GroupId)
        ),
        ?_assertEqual(
            {error, signature},
            checked(
                [
                    pick(3, Nodes),
                    pick(2, Nodes),
                    pick(1, Nodes)
                    | lists:nthtail(3, Nodes)
                ],
                GroupId
            )
        )
    ].

fresh() ->
    {<<Public/binary>>, _} = crypto:generate_key(ecdh, x25519),
    Public.

keys(Suite, Name) ->
    {<<Public/binary>>, <<Private/binary>>} = crypto:generate_key(eddsa, ed25519),
    Leaf = (leaf(Name))#{signature_key := Public, encryption_key := fresh()},
    {Private, fuin_leaf_node:sign(Suite, Private, Leaf, {~"group", 0})}.

duplicate_test_() ->
    {ok, Suite} = fuin_suite:find(1),
    {PrivateA, A} = keys(Suite, ~"a"),
    {_, B} = keys(Suite, ~"b"),
    Same = fuin_leaf_node:sign(Suite, PrivateA, A#{encryption_key := fresh()}, {~"group", 1}),
    Moved = fuin_leaf_node:sign(Suite, PrivateA, A, {~"group", 1}),
    Other = fun(Leaf) ->
        fuin_leaf_node:sign(
            Suite, PrivateA, Leaf#{signature_key := maps:get(signature_key, A)}, {~"group", 1}
        )
    end,
    Shared = fuin_leaf_node:sign(Suite, PrivateA, B, {~"group", 1}),
    {Nodes, GroupId} = sample(2),
    {leaf, #{encryption_key := Taken}} = hd(Nodes),
    [
        ?_assertEqual(ok, fuin_tree:validate(Suite, built([{leaf, A}]), ~"group")),
        ?_assertEqual(
            {error, signature},
            fuin_tree:validate(Suite, built([{leaf, A}, undefined, {leaf, B}]), ~"group")
        ),
        ?_assertEqual(
            {error, duplicate_key},
            fuin_tree:validate(Suite, built([{leaf, A}, undefined, {leaf, Same}]), ~"group")
        ),
        ?_assertEqual(
            {error, duplicate_key},
            fuin_tree:validate(Suite, built([{leaf, A}, undefined, {leaf, Moved}]), ~"group")
        ),
        ?_assertEqual(
            {error, signature},
            fuin_tree:validate(Suite, built([{leaf, A}, undefined, {leaf, Shared}]), ~"group")
        ),
        ?_assertEqual(
            {error, duplicate_key},
            fuin_tree:validate(
                Suite,
                built([{leaf, A}, undefined, {leaf, Other(B#{encryption_key := fresh()})}]),
                ~"group"
            )
        ),
        ?_assertEqual(
            {error, duplicate_key}, checked(changed(Nodes, 1, #{encryption_key => Taken}), GroupId)
        ),
        ?_assertEqual(
            {error, duplicate_key},
            checked(
                changed(Nodes, 1, #{
                    encryption_key => maps:get(encryption_key, element(2, pick(6, Nodes)))
                }),
                GroupId
            )
        )
    ].

%% A key nobody can encrypt to is refused before any signature is looked at,
%% and so is a second encoding of a key the tree already holds.
invalid_key_test_() ->
    {Nodes, GroupId} = sample(2),
    {leaf, #{encryption_key := <<Low:31/binary, High>>}} = hd(Nodes),
    [
        ?_assertEqual(
            {error, invalid_key}, checked(changed(Nodes, Index, #{encryption_key => Key}), GroupId)
        )
     || Index <- [0, 1, 6],
        Key <- [
            <<>>,
            ~"short",
            binary:copy(<<0>>, 32),
            <<1, 0:248>>,
            <<Low/binary, (High bor 16#80)>>,
            <<(fresh())/binary, 0>>
        ]
    ].

unmerged_test_() ->
    {Added, AddedId} = sample(12),
    {Figure, FigureId} = sample(13),
    [
        ?_assertEqual(ok, checked(Added, AddedId)),
        ?_assertEqual(ok, checked(Figure, FigureId)),
        ?_assertMatch({parent, #{unmerged_leaves := [7]}}, pick(12, Added)),
        ?_assertMatch({parent, #{unmerged_leaves := []}}, pick(8, Added)),
        ?_assertMatch({parent, #{unmerged_leaves := [5]}}, pick(12, Figure)),
        ?_assertMatch({parent, #{unmerged_leaves := [5]}}, pick(8, Figure)),
        ?_assertEqual(undefined, pick(10, Figure)),
        ?_assertEqual(
            {error, unmerged_leaves},
            checked(changed(Added, 11, #{unmerged_leaves => [3]}), AddedId)
        ),
        ?_assertEqual(
            {error, unmerged_leaves},
            checked(changed(Added, 11, #{unmerged_leaves => [8]}), AddedId)
        ),
        ?_assertEqual(
            {error, unmerged_leaves},
            checked(changed(Figure, 11, #{unmerged_leaves => [5, 7]}), FigureId)
        ),
        ?_assertEqual(
            {error, unmerged_leaves},
            checked(changed(Figure, 11, #{unmerged_leaves => []}), FigureId)
        ),
        ?_assertEqual(
            {error, unmerged_leaves},
            checked(changed(Figure, 7, #{unmerged_leaves => [5, 5]}), FigureId)
        ),
        ?_assertEqual(
            {error, unmerged_leaves},
            checked(changed(Added, 11, #{unmerged_leaves => [7, 6]}), AddedId)
        ),
        ?_assertEqual(
            {error, unmerged_leaves},
            checked(changed(Added, 11, #{unmerged_leaves => [6, 7, 7]}), AddedId)
        ),
        ?_assertEqual(
            {error, parent_hash},
            checked(changed(Added, 11, #{unmerged_leaves => [6, 7]}), AddedId)
        ),
        ?_assertEqual(
            {error, parent_hash},
            checked(changed(Added, 11, #{unmerged_leaves => []}), AddedId)
        )
    ].

parent_hash_test_() ->
    {Small, SmallId} = sample(0),
    {Nodes, GroupId} = sample(2),
    {Figure, FigureId} = sample(13),
    {parent, #{parent_hash := Hash}} = pick(2, Nodes),
    Fresh = fresh(),
    [
        ?_assertEqual(ok, checked(Small, SmallId)),
        ?_assertEqual(
            {error, parent_hash}, checked(changed(Small, 1, #{encryption_key => Fresh}), SmallId)
        ),
        ?_assertEqual(
            {error, parent_hash}, checked(changed(Small, 1, #{parent_hash => ~"x"}), SmallId)
        )
    ] ++
        [
            ?_assertEqual(
                {error, parent_hash},
                checked(changed(Nodes, Index, #{encryption_key => Fresh}), GroupId)
            )
         || Index <- [1, 3, 5, 7, 9, 11, 13]
        ] ++
        [
            ?_assertEqual({error, parent_hash}, checked(changed(Nodes, 1, Change), GroupId))
         || Change <- [
                #{parent_hash => <<>>},
                #{parent_hash => binary:part(Hash, 0, 31)},
                #{parent_hash => <<Hash/binary, 0>>},
                #{parent_hash => <<(binary:part(Hash, 0, 31))/binary, 0>>},
                #{unmerged_leaves => [0]},
                #{unmerged_leaves => [1]}
            ]
        ] ++
        [
            ?_assertEqual({error, parent_hash}, checked(changed(Figure, 7, Change), FigureId))
         || Change <- [#{encryption_key => Fresh}, #{unmerged_leaves => []}]
        ] ++
        [
            ?_assertEqual(
                {error, parent_hash},
                checked(blanked(Nodes, 2), GroupId)
            ),
            ?_assertEqual(
                {error, parent_hash},
                checked(blanked(Nodes, 0), GroupId)
            )
        ].

key_test_() ->
    Tree = built([
        {leaf, leaf(~"a")}, parent(~"p", []), {leaf, leaf(~"b")}, undefined, {leaf, leaf(~"c")}
    ]),
    [
        ?_assertEqual({ok, ~"enc a"}, fuin_tree:key(Tree, 0)),
        ?_assertEqual({ok, ~"enc p"}, fuin_tree:key(Tree, 1)),
        ?_assertEqual({ok, ~"enc c"}, fuin_tree:key(Tree, 4)),
        ?_assertEqual({error, blank}, fuin_tree:key(Tree, 3)),
        ?_assertEqual({error, blank}, fuin_tree:key(Tree, 6)),
        ?_assertEqual({error, blank}, fuin_tree:key(Tree, 99)),
        ?_assert(fuin_tree:fresh(Tree, [])),
        ?_assert(fuin_tree:fresh(Tree, [~"x", ~"y"])),
        ?_assertNot(fuin_tree:fresh(Tree, [~"x", ~"x"])),
        ?_assertNot(fuin_tree:fresh(Tree, [~"enc a"])),
        ?_assertNot(fuin_tree:fresh(Tree, [~"x", ~"enc p"])),
        ?_assertNot(fuin_tree:fresh(Tree, [~"enc c", ~"x"]))
    ].

filtered_test_() ->
    A = {leaf, leaf(~"a")},
    B = {leaf, leaf(~"b")},
    Tree = built([A, parent(~"p", []), B, undefined, {leaf, leaf(~"c")}]),
    Wide = built([A, undefined, undefined, undefined, undefined, undefined, undefined, undefined, B]),
    Unmerged = built([A, undefined, undefined, undefined, undefined, parent(~"q", [3])]),
    [
        ?_assertEqual([{1, 2}, {3, 5}], fuin_tree:filtered(Tree, 0)),
        ?_assertEqual([{1, 0}, {3, 5}], fuin_tree:filtered(Tree, 1)),
        ?_assertEqual([{3, 1}], fuin_tree:filtered(Tree, 2)),
        ?_assertEqual([{5, 4}, {3, 1}], fuin_tree:filtered(Tree, 3)),
        ?_assertEqual([], fuin_tree:filtered(fuin_tree:new(leaf(~"a")), 0)),
        ?_assertEqual([{7, 11}], fuin_tree:filtered(Wide, 0)),
        ?_assertEqual([{7, 3}], fuin_tree:filtered(Wide, 4)),
        ?_assertEqual([{9, 8}, {7, 3}], fuin_tree:filtered(Wide, 5)),
        ?_assertEqual([{11, 9}, {7, 3}], fuin_tree:filtered(Wide, 6)),
        ?_assertEqual([{3, 5}], fuin_tree:filtered(Unmerged, 0)),
        ?_assertError(function_clause, fuin_tree:filtered(Tree, 4))
    ].

rekey_test_() ->
    {ok, Suite} = fuin_suite:find(1),
    A = {leaf, leaf(~"a")},
    B = {leaf, leaf(~"b")},
    C = {leaf, leaf(~"c")},
    Tree = built([A, parent(~"p", [1]), B, parent(~"r", [1, 2]), C, parent(~"q", [])]),
    Hash = fun(Key, Above, Copath) ->
        fuin_suite:hash(
            Suite, fuin_encode:parent_hash_input(Key, Above, fuin_tree:hash(Suite, Tree, Copath))
        )
    end,
    Top = Hash(~"high", <<>>, 5),
    Set = fun(Key, ParentHash) ->
        {parent, #{encryption_key => Key, parent_hash => ParentHash, unmerged_leaves => []}}
    end,
    [
        ?_assertEqual({error, path}, fuin_tree:rekey(Suite, Tree, 0, [~"low"])),
        ?_assertEqual({error, path}, fuin_tree:rekey(Suite, Tree, 0, [])),
        ?_assertEqual({error, path}, fuin_tree:rekey(Suite, Tree, 0, [~"low", ~"high", ~"more"])),
        ?_assertEqual(
            {ok, built([A, Set(~"low", Top), B, Set(~"high", <<>>), C, parent(~"q", [])]),
                Hash(~"low", Top, 2)},
            fuin_tree:rekey(Suite, Tree, 0, [~"low", ~"high"])
        ),
        ?_assertEqual(
            {ok, built([A, Set(~"low", Top), B, Set(~"high", <<>>), C, parent(~"q", [])]),
                Hash(~"low", Top, 0)},
            fuin_tree:rekey(Suite, Tree, 1, [~"low", ~"high"])
        ),
        ?_assertEqual(
            {ok, built([A, parent(~"p", [1]), B, Set(~"high", <<>>), C]), Hash(~"high", <<>>, 1)},
            fuin_tree:rekey(Suite, Tree, 2, [~"high"])
        ),
        ?_assertEqual(
            {ok, fuin_tree:new(leaf(~"a")), <<>>},
            fuin_tree:rekey(Suite, fuin_tree:new(leaf(~"a")), 0, [])
        )
    ].

place_test_() ->
    A = {leaf, leaf(~"a")},
    Tree = built([A, parent(~"p", [1]), {leaf, leaf(~"b")}, parent(~"r", [])]),
    [
        ?_assertEqual(
            built([A, parent(~"p", [1]), {leaf, leaf(~"c")}, parent(~"r", [])]),
            fuin_tree:place(Tree, 1, leaf(~"c"))
        ),
        ?_assertEqual(
            built([A, parent(~"p", [1]), {leaf, leaf(~"b")}, parent(~"r", []), {leaf, leaf(~"c")}]),
            fuin_tree:place(Tree, 2, leaf(~"c"))
        ),
        ?_assertError(function_clause, fuin_tree:place(Tree, 4, leaf(~"c"))),
        ?_assertError(function_clause, fuin_tree:place(Tree, -1, leaf(~"c")))
    ].

%% Room for one more: a blank leaf if there is one, the leftmost, and a tree
%% twice as wide if not. Nothing else in the tree changes.
room_test_() ->
    A = {leaf, leaf(~"a")},
    B = {leaf, leaf(~"b")},
    Full = built([A, parent(~"p", []), B]),
    Holed = built([
        A, parent(~"p", []), B, parent(~"r", []), undefined, undefined, {leaf, leaf(~"d")}
    ]),
    {Leaf, Grown} = fuin_tree:seat(Full),
    [
        ?_assertEqual(2, Leaf),
        ?_assertEqual(4, fuin_tree:leaves(Grown)),
        ?_assertEqual(fuin_tree:to_nodes(Full), fuin_tree:to_nodes(Grown)),
        ?_assertEqual({2, Holed}, fuin_tree:seat(Holed)),
        ?_assertEqual({0, fuin_tree:remove(Full, 0)}, fuin_tree:seat(fuin_tree:remove(Full, 0))),
        ?_assertEqual({1, 2}, begin
            {Next, Tree} = fuin_tree:seat(fuin_tree:new(leaf(~"a"))),
            {Next, fuin_tree:leaves(Tree)}
        end)
    ].

path_copied_test() ->
    {ok, Suite} = fuin_suite:find(1),
    Padding = binary:copy(<<0>>, 4096),
    Long = binary:copy(~"long ", 20),
    <<Key:100/binary, Signature:100/binary, _/binary>> =
        <<Long/binary, Long/binary, Padding/binary>>,
    Tree = built([{leaf, leaf(~"a")}, undefined, {leaf, leaf(~"b")}]),
    {ok, Keyed, _} = fuin_tree:rekey(Suite, Tree, 0, [Key]),
    Placed = fuin_tree:place(Keyed, 0, (leaf(~"a"))#{signature := Signature}),
    ?assert(kept(Key)),
    ?assertEqual({ok, Key}, fuin_tree:key(Placed, 1)),
    ?assertEqual([], [Each || Each <- binaries(Placed), kept(Each)]).

%% A path set with `rekey/4` under a leaf that carries the parent hash it gave
%% is what `validate/3` accepts.
path_test() ->
    {ok, Suite} = fuin_suite:find(1),
    [{PrivateA, A}, {_, B}, {PrivateC, C}] = [
        begin
            {Private, Leaf} = keys(Suite, Name),
            {Private,
                fuin_leaf_node:sign(Suite, Private, Leaf#{source := {key_package, 0, 1}}, none)}
        end
     || Name <- [~"a", ~"b", ~"c"]
    ],
    Tree = built([{leaf, A}, undefined, {leaf, B}, undefined, {leaf, C}]),
    ?assertEqual(ok, fuin_tree:validate(Suite, Tree, ~"group")),
    [Low, High, Top] = [fresh(), fresh(), fresh()],
    {ok, Keyed, Hash} = fuin_tree:rekey(Suite, Tree, 0, [Low, High]),
    ?assertEqual({error, parent_hash}, fuin_tree:validate(Suite, Keyed, ~"group")),
    Signed = fun(ParentHash) ->
        fuin_leaf_node:sign(Suite, PrivateA, A#{source := {commit, ParentHash}}, {~"group", 0})
    end,
    ?assertEqual(
        ok, fuin_tree:validate(Suite, fuin_tree:place(Keyed, 0, Signed(Hash)), ~"group")
    ),
    ?assertEqual(
        {error, parent_hash},
        fuin_tree:validate(Suite, fuin_tree:place(Keyed, 0, Signed(~"other")), ~"group")
    ),
    {ok, Again, Next} = fuin_tree:rekey(
        Suite, fuin_tree:place(Keyed, 0, Signed(Hash)), 2, [Top]
    ),
    ?assertMatch({ok, _}, fuin_tree:member(Again, 2)),
    ?assertEqual({error, blank}, fuin_tree:key(Again, 5)),
    ?assertEqual({ok, Low}, fuin_tree:key(Again, 1)),
    ?assertEqual({ok, Top}, fuin_tree:key(Again, 3)),
    Last = fuin_leaf_node:sign(Suite, PrivateC, C#{source := {commit, Next}}, {~"group", 2}),
    ?assertEqual(ok, fuin_tree:validate(Suite, fuin_tree:place(Again, 2, Last), ~"group")).

%% A leaf that joins after two commits is unmerged at a parent on the far side
%% of the first committer. The parent hash above was taken before it joined,
%% so the check takes the leaf and its mention back out, two levels down.
late_test() ->
    {ok, Suite} = fuin_suite:find(1),
    Members = [
        begin
            {Private, Leaf} = keys(Suite, <<"m", (integer_to_binary(N))/binary>>),
            {Private,
                fuin_leaf_node:sign(Suite, Private, Leaf#{source := {key_package, 0, 1}}, none)}
        end
     || N <- lists:seq(0, 7)
    ],
    Seven = lists:join(undefined, [{leaf, Leaf} || {_, Leaf} <- lists:droplast(Members)]),
    [First, _, _, _, Fifth, _, _, {_, Last}] = Members,
    Signed = fun(Tree, Index, {Private, Leaf}) ->
        {ok, Keyed, Hash} = fuin_tree:rekey(Suite, Tree, Index, [fresh(), fresh(), fresh()]),
        fuin_tree:place(
            Keyed,
            Index,
            fuin_leaf_node:sign(
                Suite,
                Private,
                Leaf#{source := {commit, Hash}, encryption_key := fresh()},
                {~"group", Index}
            )
        )
    end,
    Twice = Signed(Signed(built(Seven), 4, Fifth), 0, First),
    ?assertEqual(ok, fuin_tree:validate(Suite, Twice, ~"group")),
    {7, Late} = fuin_tree:add(Twice, Last),
    ?assertMatch({parent, #{unmerged_leaves := [7]}}, lists:nth(12, fuin_tree:to_nodes(Late))),
    ?assertMatch({parent, #{unmerged_leaves := [7]}}, lists:nth(8, fuin_tree:to_nodes(Late))),
    ?assertEqual(ok, fuin_tree:validate(Suite, Late, ~"group")).

%% Adding from a leaf on gives what adding from the start gives, as long as
%% nothing before it is blank.
from_test() ->
    A = leaf(~"a"),
    Tree = built([{leaf, A}, undefined, {leaf, A}, undefined, undefined, undefined, {leaf, A}]),
    New = leaf(~"n"),
    ?assertEqual(fuin_tree:add(Tree, New), fuin_tree:add(Tree, New, 0)),
    ?assertEqual(fuin_tree:add(Tree, New), fuin_tree:add(Tree, New, 2)),
    ?assertMatch({2, _}, fuin_tree:add(Tree, New)),
    {2, Three} = fuin_tree:add(Tree, New),
    ?assertMatch({4, _}, fuin_tree:add(Three, New, 3)),
    ?assertMatch({4, _}, fuin_tree:add(Three, New, 4)),
    ?assertError(function_clause, fuin_tree:add(Three, New, 5)),
    Full = built([{leaf, A}, undefined, {leaf, A}]),
    ?assertEqual(fuin_tree:add(Full, New), fuin_tree:add(Full, New, 2)),
    ?assertMatch({2, _}, fuin_tree:add(Full, New, 1)).
