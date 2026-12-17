-module(fuin_treekem_tests).

-include_lib("eunit/include/eunit.hrl").

vector_test_() ->
    [
        {
            lists:flatten(
                io_lib:format("~p ~p", [
                    fuin_vectors:int(V, ~"cipher_suite"),
                    length(fuin_vectors:list(V, ~"leaves_private"))
                ])
            ),
            [
                ?_test(held(V))
                | [?_test(path(V, Path)) || Path <- fuin_vectors:list(V, ~"update_paths")]
            ]
        }
     || V <- fuin_vectors:load("treekem")
    ].

tree(V) ->
    {ok, Nodes} = fuin_decode:ratchet_tree(fuin_vectors:hex(V, ~"ratchet_tree")),
    {ok, Tree} = fuin_tree:from_nodes(Nodes),
    Tree.

context(V) ->
    #{
        version => 1,
        cipher_suite => fuin_vectors:int(V, ~"cipher_suite"),
        group_id => fuin_vectors:hex(V, ~"group_id"),
        epoch => fuin_vectors:int(V, ~"epoch"),
        tree_hash => <<>>,
        confirmed_transcript_hash => fuin_vectors:hex(V, ~"confirmed_transcript_hash"),
        extensions => []
    }.

%% The private keys of each member: its leaf key and the key of each parent
%% it has a path secret for.
-spec members(json:decode_value()) ->
    #{non_neg_integer() => {Signature :: binary(), fuin_treekem:keys()}}.
members(V) ->
    Suite = fuin_vectors:suite(V),
    #{
        fuin_vectors:int(Member, ~"index") => {
            fuin_vectors:hex(Member, ~"signature_priv"),
            maps:from_list([
                {
                    2 * fuin_vectors:int(Member, ~"index"),
                    fuin_vectors:hex(Member, ~"encryption_priv")
                }
                | [
                    {fuin_vectors:int(Secret, ~"node"), private(Suite, Secret)}
                 || Secret <- fuin_vectors:list(Member, ~"path_secrets")
                ]
            ])
        }
     || Member <- fuin_vectors:list(V, ~"leaves_private")
    }.

private(Suite, Secret) ->
    {_, Private} = fuin_treekem:key_pair(Suite, fuin_vectors:hex(Secret, ~"path_secret")),
    Private.

%% Every private key is the key of a node in use.
held(V) ->
    Suite = fuin_vectors:suite(V),
    Tree = tree(V),
    Members = members(V),
    ?assertEqual(
        [Leaf || {Leaf, _} <- fuin_tree:members(Tree)], lists:sort(maps:keys(Members))
    ),
    [
        ?assertEqual({ok, fuin_hpke:public(Suite, Private)}, fuin_tree:key(Tree, Index))
     || _ := {_, Keys} <- Members, Index := Private <- Keys
    ].

path(V, Sent) ->
    Suite = fuin_vectors:suite(V),
    Tree = tree(V),
    Members = members(V),
    Sender = fuin_vectors:int(Sent, ~"sender"),
    {ok, #{path := #{} = Path}} = fuin_decode:commit(
        <<0, 1, (fuin_vectors:hex(Sent, ~"update_path"))/binary>>
    ),
    CommitSecret = fuin_vectors:hex(Sent, ~"commit_secret"),
    Secrets = lists:enumerate(0, fuin_vectors:list(Sent, ~"path_secrets")),
    [
        begin
            {ok, #{tree := After, keys := Keys1, commit_secret := Commit, context := Context}} =
                fuin_treekem:decap(Suite, Tree, Keys, Me, Sender, Path, context(V), []),
            ?assertEqual(CommitSecret, Commit),
            ?assertEqual(fuin_vectors:hex(Sent, ~"tree_hash_after"), fuin_tree:hash(Suite, After)),
            ?assertEqual(fuin_vectors:hex(Sent, ~"tree_hash_after"), maps:get(tree_hash, Context)),
            {Public, Private} = fuin_treekem:key_pair(Suite, binary:decode_hex(Hex)),
            ?assertEqual([Private], [
                Key
             || Index := Key <- Keys1, {ok, Public} =:= fuin_tree:key(After, Index)
            ]),
            consistent(Suite, After, Keys1)
        end
     || {Me, Hex} <- Secrets, is_binary(Hex), #{Me := {_, Keys}} <- [Members]
    ],
    ?assertEqual(
        [Sender],
        [Me || {Me, null} <- Secrets, is_map_key(Me, Members)]
    ),
    #{Sender := {SignatureKey, SenderKeys}} = Members,
    {ok, Template} = fuin_tree:member(Tree, Sender),
    #{
        path := New,
        tree := NewTree,
        keys := NewKeys,
        commit_secret := NewCommit,
        context := NewContext
    } =
        fuin_treekem:encap(Suite, Tree, SenderKeys, Sender, Template, SignatureKey, context(V), []),
    ?assertEqual(
        {ok, #{proposals => [], path => New}},
        fuin_decode:commit(fuin_encode:commit(#{proposals => [], path => New}))
    ),
    consistent(Suite, NewTree, NewKeys),
    ?assertEqual(ok, fuin_tree:validate(Suite, NewTree, fuin_vectors:hex(V, ~"group_id"))),
    [
        begin
            {ok, #{tree := Received, keys := Keys1, commit_secret := Commit, context := Context}} =
                fuin_treekem:decap(Suite, Tree, Keys, Me, Sender, New, context(V), []),
            ?assertEqual(NewCommit, Commit),
            ?assertEqual(NewTree, Received),
            ?assertEqual(NewContext, Context),
            consistent(Suite, Received, Keys1)
        end
     || Me := {_, Keys} <- Members, Me =/= Sender
    ].

consistent(Suite, Tree, Keys) ->
    [
        ?assertEqual({ok, fuin_hpke:public(Suite, Private)}, fuin_tree:key(Tree, Index))
     || Index := Private <- Keys
    ].

%% A group made here: member N has its leaf key and nothing else, as after
%% being added without a path.
-record(group, {suite, tree, members, context}).

group(Id, Size) ->
    {ok, Suite} = fuin_suite:find(Id),
    {Leaf, Member} = joiner(Suite, 0),
    grown(
        #group{
            suite = Suite,
            tree = fuin_tree:new(Leaf),
            members = #{0 => Member},
            context = #{
                version => 1,
                cipher_suite => Id,
                group_id => ~"group",
                epoch => 7,
                tree_hash => <<>>,
                confirmed_transcript_hash => ~"transcript",
                extensions => []
            }
        },
        Size - 1
    ).

grown(Group, 0) ->
    Group;
grown(Group, More) ->
    {_, Added} = added(Group),
    grown(Added, More - 1).

added(#group{suite = Suite, tree = Tree, members = Members} = Group) ->
    {Node, Member} = joiner(Suite, map_size(Members)),
    {Leaf, Tree1} = fuin_tree:add(Tree, Node),
    {Leaf, Group#group{tree = Tree1, members = Members#{Leaf => Member}}}.

joiner(#{sig := Sig} = Suite, Number) ->
    {<<SignaturePublic/binary>>, <<SignaturePrivate/binary>>} = signature_pair(Sig),
    {Public, Private} = fuin_hpke:derive_key_pair(Suite, crypto:strong_rand_bytes(32)),
    Leaf = fuin_leaf_node:sign(
        Suite,
        SignaturePrivate,
        #{
            encryption_key => Public,
            signature_key => SignaturePublic,
            credential => {basic, integer_to_binary(Number)},
            capabilities => #{
                versions => [1],
                cipher_suites => [1],
                extensions => [],
                proposals => [],
                credentials => [1]
            },
            source => {key_package, 0, 1},
            extensions => [],
            signature => <<>>
        },
        none
    ),
    {Leaf, {SignaturePrivate, Private}}.

signature_pair(ed25519) -> crypto:generate_key(eddsa, ed25519);
signature_pair(ed448) -> crypto:generate_key(eddsa, ed448);
signature_pair(p256) -> crypto:generate_key(ecdh, secp256r1);
signature_pair(p384) -> crypto:generate_key(ecdh, secp384r1);
signature_pair(p521) -> crypto:generate_key(ecdh, secp521r1).

%% What each member holds: here only its own leaf key, plus what `Keys` says.
keys(#group{members = Members}, Leaf, Keys) ->
    #{Leaf := {_, Private}} = Members,
    maps:merge(#{2 * Leaf => Private}, maps:get(Leaf, Keys, #{})).

sent(Group, Sender, Keys, Excluded) ->
    #group{suite = Suite, tree = Tree, members = Members, context = Context} = Group,
    #{Sender := {SignatureKey, _}} = Members,
    {ok, Template} = fuin_tree:member(Tree, Sender),
    fuin_treekem:encap(
        Suite, Tree, keys(Group, Sender, Keys), Sender, Template, SignatureKey, Context, Excluded
    ).

received(Group, Me, Sender, Keys, Path, Excluded) ->
    #group{suite = Suite, tree = Tree, context = Context} = Group,
    fuin_treekem:decap(Suite, Tree, keys(Group, Me, Keys), Me, Sender, Path, Context, Excluded).

%% One commit after another, each by the next member. Everyone ends each one
%% with the same tree and commit secret, and with a key for every node above
%% its leaf that is in use.
rounds_test_() ->
    [
        {timeout, 60, {lists:flatten(io_lib:format("~p ~p", [Id, Size])), ?_test(rounds(Id, Size))}}
     || {Id, Sizes} <- [
            {1, lists:seq(1, 9)}, {2, [5]}, {3, [5]}, {4, [3]}, {5, [3]}, {6, [3]}, {7, [3]}
        ],
        Size <- Sizes
    ].

rounds(Id, Size) ->
    Group = group(Id, Size),
    committed(Group, #{}, lists:seq(0, Size - 1) ++ [0]).

committed(_, _, []) ->
    ok;
committed(Group, Keys, [Sender | Rest]) ->
    #group{suite = Suite, tree = Tree, members = Members} = Group,
    #{path := Path, tree := Tree1, keys := SenderKeys, commit_secret := Commit, context := Context} =
        sent(Group, Sender, Keys, []),
    ?assertEqual(fuin_suite:nh(Suite), byte_size(Commit)),
    ?assertEqual(fuin_tree:hash(Suite, Tree1), maps:get(tree_hash, Context)),
    ?assertEqual(ok, fuin_tree:validate(Suite, Tree1, ~"group")),
    ?assertEqual(length(fuin_tree:filtered(Tree, Sender)), length(maps:get(nodes, Path))),
    whole(Suite, Tree1, Sender, SenderKeys),
    Others =
        #{
            Me => begin
                {ok, #{tree := Tree1, keys := Mine, commit_secret := Commit, context := Context}} =
                    received(Group, Me, Sender, Keys, Path, []),
                whole(Suite, Tree1, Me, Mine),
                maps:remove(2 * Me, Mine)
            end
         || Me := _ <- Members, Me =/= Sender
        },
    #{Sender := {SignatureKey, _}} = Members,
    #{2 * Sender := LeafKey} = SenderKeys,
    committed(
        Group#group{tree = Tree1, members = Members#{Sender := {SignatureKey, LeafKey}}},
        Others#{Sender => maps:remove(2 * Sender, SenderKeys)},
        Rest
    ).

%% The tree invariant from this member's side: it holds the key of its leaf
%% and of every node in use above it, and nothing else.
whole(Suite, Tree, Leaf, Keys) ->
    Above = [
        Index
     || Index <- fuin_tree_math:direct_path(2 * Leaf, fuin_tree:leaves(Tree)),
        {ok, _} <- [fuin_tree:key(Tree, Index)]
    ],
    ?assertEqual(lists:sort([2 * Leaf | Above]), lists:sort(maps:keys(Keys))),
    consistent(Suite, Tree, Keys).

alone_test() ->
    Group = #group{suite = Suite} = group(1, 1),
    #{path := #{nodes := []}, keys := Keys, commit_secret := Commit, tree := Tree} =
        sent(Group, 0, #{}, []),
    ?assertEqual(32, byte_size(Commit)),
    ?assertMatch({ok, #{source := {commit, <<>>}}}, fuin_tree:member(Tree, 0)),
    whole(Suite, Tree, 0, Keys).

%% A member added in the same commit gets no ciphertext. It learns the path
%% secret of the lowest parent it shares with the committer from the Welcome.
welcome_test_() ->
    [{timeout, 60, ?_test(welcome(Size))} || Size <- lists:seq(1, 8)].

welcome(Size) ->
    {New, Group} = added(group(1, Size)),
    #group{suite = Suite, members = Members} = Group,
    #{path := Path, tree := Tree, commit_secret := Commit, path_secrets := Secrets} =
        sent(Group, 0, #{}, [New]),
    ?assertEqual(
        [
            length(fuin_tree:resolution(Group#group.tree, Copath) -- [2 * New])
         || {_, Copath} <- fuin_tree:filtered(Group#group.tree, 0)
        ],
        [length(Ciphertexts) || #{encrypted_path_secret := Ciphertexts} <- maps:get(nodes, Path)]
    ),
    [
        ?assertMatch(
            {ok, #{tree := Tree, commit_secret := Commit}}, received(Group, Me, 0, #{}, Path, [New])
        )
     || Me := _ <- Members, Me =/= 0, Me =/= New
    ],
    ?assertEqual({error, no_key}, received(Group, New, 0, #{}, Path, [New])),
    Mine = fuin_tree_math:direct_path(2 * New, fuin_tree:leaves(Tree)),
    [{Shared, Secret} | _] = [Pair || {Index, _} = Pair <- Secrets, lists:member(Index, Mine)],
    #{New := {_, Private}} = Members,
    {ok, Keys} = fuin_treekem:join(Suite, Tree, #{2 * New => Private}, New, 0, Secret),
    whole(Suite, Tree, New, Keys),
    ?assert(is_map_key(Shared, Keys)),
    ?assertEqual(
        {error, path_secret},
        fuin_treekem:join(Suite, Tree, #{2 * New => Private}, New, 0, crypto:strong_rand_bytes(32))
    ),
    [
        ?assertEqual(
            {error, path_secret},
            fuin_treekem:join(Suite, Tree, #{2 * New => Private}, New, 0, Other)
        )
     || {Index, Other} <- Secrets, Index =/= Shared
    ],
    case Size > 1 of
        true -> ?assertEqual({error, path}, received(Group, 1, 0, #{}, Path, []));
        false -> ok
    end.

%% A member added earlier without a path holds none of the keys above it.
%% The next commit is encrypted to its leaf.
unmerged_test() ->
    Group = #group{suite = Suite} = group(1, 4),
    #{path := First, tree := Tree1, keys := Keys0} = sent(Group, 0, #{}, []),
    {ok, #{keys := Keys1}} = received(Group, 1, 0, #{}, First, []),
    #group{members = Members} = Group,
    #{2 * 0 := LeafKey} = Keys0,
    #{0 := {SignatureKey, _}} = Members,
    {Late, Grown} = added(Group#group{
        tree = Tree1, members = Members#{0 := {SignatureKey, LeafKey}}
    }),
    ?assertEqual(4, Late),
    Held = #{0 => maps:remove(0, Keys0), 1 => maps:remove(2, Keys1)},
    #{path := Path, tree := Tree2, commit_secret := Commit} = sent(Grown, 1, Held, []),
    {ok, #{keys := LateKeys, commit_secret := Commit, tree := Tree2}} =
        received(Grown, Late, 1, #{}, Path, []),
    whole(Suite, Tree2, Late, LateKeys),
    {ok, #{keys := FirstKeys, commit_secret := Commit}} = received(Grown, 0, 1, Held, Path, []),
    whole(Suite, Tree2, 0, FirstKeys).

%% A member added in this commit is left out of a resolution it is in as an
%% unmerged leaf, too.
excluded_test() ->
    Group = #group{suite = Suite, members = Members} = group(1, 7),
    #{path := First, tree := Tree1, keys := Keys6} = sent(Group, 6, #{}, []),
    Earlier =
        #{
            Me => begin
                {ok, #{keys := Mine}} = received(Group, Me, 6, #{}, First, []),
                maps:remove(2 * Me, Mine)
            end
         || Me <- lists:seq(0, 5)
        },
    #{6 := {SignatureKey, _}} = Members,
    #{12 := LeafKey} = Keys6,
    {New, Grown} = added(Group#group{
        tree = Tree1, members = Members#{6 := {SignatureKey, LeafKey}}
    }),
    Held = Earlier#{6 => maps:remove(12, Keys6)},
    ?assertEqual(7, New),
    ?assertEqual([11, 14], fuin_tree:resolution(Grown#group.tree, 11)),
    #{path := Path, tree := Tree2, commit_secret := Commit, path_secrets := Secrets} =
        sent(Grown, 0, Held, [New]),
    ?assertMatch([_, _, #{encrypted_path_secret := [_]}], maps:get(nodes, Path)),
    [
        ?assertMatch({ok, #{commit_secret := Commit}}, received(Grown, Me, 0, Held, Path, [New]))
     || Me <- lists:seq(1, 6)
    ],
    ?assertEqual({error, no_key}, received(Grown, New, 0, #{}, Path, [New])),
    #{New := {_, Private}} = Grown#group.members,
    {7, <<Top/binary>>} = lists:last(Secrets),
    {ok, Keys} = fuin_treekem:join(Suite, Tree2, #{2 * New => Private}, New, 0, Top),
    ?assertEqual([7, 14], lists:sort(maps:keys(Keys))),
    consistent(Suite, Tree2, Keys).

%% A proposal that blanked nodes before the commit leaves no key behind for
%% them.
removed_test() ->
    Group = #group{suite = Suite, members = Members} = group(1, 4),
    #{path := First, tree := Tree1} = sent(Group, 0, #{}, []),
    Held =
        #{
            Me => begin
                {ok, #{keys := Mine}} = received(Group, Me, 0, #{}, First, []),
                maps:remove(2 * Me, Mine)
            end
         || Me <- [1, 2, 3]
        },
    Gone = Group#group{tree = fuin_tree:remove(Tree1, 0), members = maps:remove(0, Members)},
    ?assertEqual([1, 3], lists:sort(maps:keys(maps:get(1, Held)))),
    ?assertEqual({error, blank}, fuin_tree:key(Gone#group.tree, 1)),
    #{path := Path, tree := Tree2, keys := SenderKeys, commit_secret := Commit} =
        sent(Gone, 2, Held, []),
    whole(Suite, Tree2, 2, SenderKeys),
    [
        begin
            {ok, #{keys := Mine, commit_secret := Commit}} = received(Gone, Me, 2, Held, Path, []),
            whole(Suite, Tree2, Me, Mine)
        end
     || Me <- [1, 3]
    ].

%% A new member is only given keys of nodes the commit set. Without a path
%% there are none, and a node that lists it as unmerged has a key from before
%% it joined.
join_test() ->
    Pair = #group{suite = Suite, tree = Small, members = #{1 := {_, Second}}} = group(1, 2),
    ?assertEqual(
        {error, path_secret},
        fuin_treekem:join(Suite, Small, #{2 => Second}, 1, 0, crypto:strong_rand_bytes(32))
    ),
    #{tree := Set, path_secrets := [{1, Low}]} = sent(Pair, 0, #{}, []),
    ?assertMatch({ok, #{1 := _}}, fuin_treekem:join(Suite, Set, #{2 => Second}, 1, 0, Low)),
    ?assertEqual(
        {error, path_secret}, fuin_treekem:join(Suite, Set, #{2 => Second}, 1, 0, <<Low/binary, 0>>)
    ),
    Group = #group{members = Members} = group(1, 3),
    #{tree := Tree1, keys := Keys0, path_secrets := [{1, _}, {3, Old}]} = sent(Group, 0, #{}, []),
    #{0 := {SignatureKey, _}} = Members,
    {3, #group{tree = Tree2, members = #{3 := {_, Private}}}} = added(Group#group{
        tree = Tree1, members = Members#{0 := {SignatureKey, maps:get(0, Keys0)}}
    }),
    ?assertEqual([3, 6], fuin_tree:resolution(Tree2, 3)),
    ?assertEqual(
        {error, path_secret}, fuin_treekem:join(Suite, Tree2, #{6 => Private}, 3, 0, Old)
    ).

%% The nodes a new member shares with the committer are counted from the
%% committer's leaf, wherever that is.
far_test() ->
    Group = #group{suite = Suite, members = Members} = group(1, 4),
    #{0 := {SignatureKey, _}, 2 := {_, Third}} = Members,
    #{tree := Once, path_secrets := [{1, _}, {3, High}]} = sent(Group, 1, #{}, []),
    {ok, Keys} = fuin_treekem:join(Suite, Once, #{4 => Third}, 2, 1, High),
    ?assertEqual([3, 4], lists:sort(maps:keys(Keys))),
    #{tree := Tree1, keys := Keys0} = sent(Group, 0, #{}, []),
    Next = Group#group{tree = Tree1, members = Members#{0 := {SignatureKey, maps:get(0, Keys0)}}},
    #{tree := Twice, path_secrets := [{5, _}, {3, Top}]} = sent(Next, 2, #{}, []),
    {ok, Mine} = fuin_treekem:join(Suite, Twice, #{0 => maps:get(0, Keys0)}, 0, 2, Top),
    ?assertEqual([0, 3], lists:sort(maps:keys(Mine))).

%% A commit signed with a key that is not the leaf's would be refused by
%% everyone else, so it is not made.
signer_test() ->
    #group{suite = Suite, tree = Tree, members = Members, context = Context} = group(1, 3),
    #{0 := {_, Private}, 1 := {Other, _}} = Members,
    {ok, Template} = fuin_tree:member(Tree, 0),
    ?assertError(
        badarg,
        fuin_treekem:encap(Suite, Tree, #{0 => Private}, 0, Template, Other, Context, [])
    ).

refused_test_() ->
    Group = #group{suite = Suite, tree = Tree, members = Members, context = Context} = group(1, 4),
    #{path := Path} = sent(Group, 0, #{}, []),
    #{leaf_node := Leaf, nodes := [Low, High]} = Path,
    #{0 := {SignatureKey, _}} = Members,
    Signed = fun(Changed) -> fuin_leaf_node:sign(Suite, SignatureKey, Changed, {~"group", 0}) end,
    {ok, #{encryption_key := Current}} = fuin_tree:member(Tree, 0),
    {ok, Other} = fuin_tree:key(Tree, 4),
    {Unused, _} = fuin_hpke:derive_key_pair(Suite, crypto:strong_rand_bytes(32)),
    #{encrypted_path_secret := [{KemOutput, Ciphertext}]} = Low,
    #{2 := {_, Private}} = Members,
    {ok, #{context := Sealed}} = received(Group, 1, 0, #{}, Path, []),
    #{path_secrets := [{1, Lowest} | _]} = Again = sent(Group, 0, #{}, []),
    #{path := #{nodes := [AgainLow, AgainHigh]} = AgainPath, context := AgainSealed} = Again,
    {ok, LongKem, Long} = fuin_crypto:encrypt_with_label(
        Suite,
        fuin_hpke:public(Suite, element(2, maps:get(1, Members))),
        ~"UpdatePathNode",
        fuin_encode:group_context(AgainSealed),
        <<Lowest/binary, 0>>
    ),
    {ok, Kem, Wrong} = fuin_crypto:encrypt_with_label(
        Suite,
        fuin_hpke:public(Suite, element(2, maps:get(1, Members))),
        ~"UpdatePathNode",
        fuin_encode:group_context(Sealed),
        crypto:strong_rand_bytes(32)
    ),
    [
        ?_assertMatch({ok, _}, received(Group, 1, 0, #{}, Path, [])),
        ?_assertMatch({ok, _}, received(Group, 2, 0, #{}, Path, [])),
        ?_assertMatch({ok, _}, received(Group, 3, 0, #{}, Path, []))
    ] ++
        [
            ?_assertEqual({error, Reason}, received(Group, 1, 0, #{}, Changed, []))
         || {Reason, Changed} <- [
                {leaf, Path#{leaf_node := Leaf#{source := update}}},
                {leaf, Path#{leaf_node := Leaf#{source := {key_package, 0, 1}}}},
                {signature, Path#{leaf_node := Leaf#{extensions := [{9, <<>>}]}}},
                {signature, Path#{leaf_node := Leaf#{source := {commit, ~"other"}}}},
                {parent_hash, Path#{leaf_node := Signed(Leaf#{source := {commit, ~"other"}})}},
                {parent_hash, Path#{leaf_node := Signed(Leaf#{source := {commit, <<>>}})}},
                {duplicate_key, Path#{leaf_node := Signed(Leaf#{encryption_key := Current})}},
                {duplicate_key, Path#{leaf_node := Signed(Leaf#{encryption_key := Other})}},
                {duplicate_key, Path#{nodes := [Low#{encryption_key := Other}, High]}},
                {duplicate_key, Path#{nodes := [Low, High#{encryption_key := Current}]}},
                {duplicate_key, Path#{
                    nodes := [Low, High#{encryption_key := maps:get(encryption_key, Low)}]
                }},
                {duplicate_key, Path#{
                    nodes := [Low#{encryption_key := maps:get(encryption_key, Leaf)}, High]
                }},
                {path, Path#{nodes := [Low]}},
                {path, Path#{nodes := []}},
                {path, Path#{nodes := [Low, High, High#{encryption_key := Unused}]}},
                {invalid_key, Path#{nodes := [Low, High, High#{encryption_key := ~"third"}]}},
                {invalid_key, Path#{nodes := [Low, High#{encryption_key := ~"other key"}]}},
                {invalid_key, Path#{nodes := [Low#{encryption_key := <<0:256>>}, High]}},
                {invalid_key, Path#{leaf_node := Signed(Leaf#{encryption_key := <<1:256/little>>})}},
                {path, Path#{nodes := [Low#{encrypted_path_secret := []}, High]}},
                {path, Path#{
                    nodes := [
                        Low#{
                            encrypted_path_secret := [
                                {KemOutput, Ciphertext}, {KemOutput, Ciphertext}
                            ]
                        },
                        High
                    ]
                }},
                {path, Path#{nodes := [Low, High#{encrypted_path_secret := []}]}},
                {parent_hash, Path#{nodes := [Low, High#{encryption_key := Unused}]}},
                {parent_hash, Path#{nodes := [Low#{encryption_key := Unused}, High]}},
                {decrypt, Path#{
                    nodes := [Low#{encrypted_path_secret := [{KemOutput, flip(Ciphertext)}]}, High]
                }},
                {decrypt, Path#{
                    nodes := [Low#{encrypted_path_secret := [{flip(KemOutput), Ciphertext}]}, High]
                }},
                {path_secret, Path#{nodes := [Low#{encrypted_path_secret := [{Kem, Wrong}]}, High]}}
            ]
        ] ++
        [
            ?_assertMatch({ok, _}, received(Group, 1, 0, #{}, AgainPath, [])),
            ?_assertEqual(
                {error, path_secret},
                received(
                    Group,
                    1,
                    0,
                    #{},
                    AgainPath#{
                        nodes := [AgainLow#{encrypted_path_secret := [{LongKem, Long}]}, AgainHigh]
                    },
                    []
                )
            ),
            ?_assertEqual({error, signature}, received(Group, 1, 2, #{}, Path, [])),
            ?_assertEqual({error, no_key}, received(Group, 0, 0, #{}, Path, [])),
            ?_assertEqual(
                {error, no_key},
                fuin_treekem:decap(Suite, Tree, #{}, 1, 0, Path, Context, [])
            ),
            ?_assertEqual(
                {error, no_key},
                fuin_treekem:decap(Suite, Tree, #{4 => Private}, 1, 0, Path, Context, [])
            ),
            ?_assertEqual(
                {error, decrypt},
                fuin_treekem:decap(Suite, Tree, #{2 => Private}, 1, 0, Path, Context, [])
            ),
            ?_assertEqual(
                {error, decrypt},
                received(Group#group{context = Context#{epoch := 8}}, 1, 0, #{}, Path, [])
            ),
            ?_assertEqual(
                {error, signature},
                received(Group#group{context = Context#{group_id := ~"other"}}, 1, 0, #{}, Path, [])
            )
        ].

flip(<<Byte, Rest/binary>>) -> <<(Byte bxor 1), Rest/binary>>.

key_pair_test() ->
    {ok, Suite} = fuin_suite:find(1),
    {Public, Private} = fuin_treekem:key_pair(Suite, ~"path secret"),
    ?assertEqual(Public, fuin_hpke:public(Suite, Private)),
    ?assertEqual(
        {Public, Private},
        fuin_hpke:derive_key_pair(Suite, fuin_crypto:derive_secret(Suite, ~"path secret", ~"node"))
    ).

bare_test_() ->
    Group = #group{suite = Suite, tree = Tree, members = Members, context = Context} = group(1, 3),
    #{path := Path} = sent(Group, 0, #{}, []),
    #{0 := {SignatureKey, Private}, 1 := {_, Mine}} = Members,
    {ok, Template} = fuin_tree:member(Tree, 0),
    Keys = #{0 => Private},
    [
        ?_assertEqual(badarg, fuin_vectors:bare(fuin_treekem, Function, Args))
     || {Function, Args} <- [
            {key_pair, [Suite, not_a_secret]},
            {key_pair, [#{}, ~"SECRET"]},
            {encap, [Suite, Tree, Keys, 0, Template, not_a_key, Context, []]},
            {encap, [Suite, Tree, not_keys, 0, Template, SignatureKey, Context, []]},
            {encap, [Suite, Tree, Keys, 9, Template, SignatureKey, Context, []]},
            {encap, [Suite, Tree, Keys, 0, #{}, SignatureKey, Context, []]},
            {encap, [Suite, Tree, Keys, 0, Template, SignatureKey, #{}, []]},
            {encap, [Suite, Tree, Keys, 0, Template, SignatureKey, Context, not_a_list]},
            {encap, [Suite, not_a_tree, Keys, 0, Template, SignatureKey, Context, []]},
            {encap, [#{}, Tree, Keys, 0, Template, SignatureKey, Context, []]},
            {decap, [Suite, Tree, #{2 => Mine}, 1, 0, #{}, Context, []]},
            {decap, [Suite, Tree, #{2 => Mine}, 1, 0, Path, #{}, []]},
            {decap, [Suite, Tree, #{2 => Mine}, 1, 0, Path#{nodes := [#{}, #{}]}, Context, []]},
            {decap, [
                Suite,
                Tree,
                #{2 => Mine},
                1,
                0,
                Path#{
                    nodes := [
                        maps:remove(encrypted_path_secret, Node)
                     || Node <- maps:get(nodes, Path)
                    ]
                },
                Context,
                []
            ]},
            {decap, [Suite, Tree, #{2 => not_a_key}, 1, 0, Path, Context, []]},
            {decap, [Suite, Tree, not_keys, 1, 0, Path, Context, []]},
            {decap, [Suite, Tree, #{2 => Mine}, 1, 9, Path, Context, []]},
            {decap, [Suite, Tree, #{2 => Mine}, 1, 0, Path, Context, not_a_list]},
            {decap, [Suite, not_a_tree, #{2 => Mine}, 1, 0, Path, Context, []]},
            {join, [Suite, Tree, #{2 => Mine}, 1, 0, not_a_secret]},
            {join, [Suite, Tree, not_keys, 1, 0, ~"SECRET"]},
            {join, [Suite, Tree, #{2 => Mine}, 9, 0, ~"SECRET"]},
            {join, [Suite, not_a_tree, #{2 => Mine}, 1, 0, ~"SECRET"]}
        ]
    ].
