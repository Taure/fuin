-module(fuin_leaf_node_tests).

-include_lib("eunit/include/eunit.hrl").

leaf(Suite, Source) ->
    {<<Public/binary>>, <<Private/binary>>} = pair(Suite),
    Leaf = #{
        encryption_key => ~"encryption key",
        signature_key => Public,
        credential => {basic, ~"alice"},
        capabilities => #{
            versions => [1],
            cipher_suites => [1],
            extensions => [],
            proposals => [],
            credentials => [1]
        },
        source => Source,
        extensions => [],
        signature => <<>>
    },
    {Private, Leaf}.

pair(#{sig := ed25519}) -> crypto:generate_key(eddsa, ed25519);
pair(#{sig := ed448}) -> crypto:generate_key(eddsa, ed448);
pair(#{sig := p256}) -> crypto:generate_key(ecdh, secp256r1);
pair(#{sig := p384}) -> crypto:generate_key(ecdh, secp384r1);
pair(#{sig := p521}) -> crypto:generate_key(ecdh, secp521r1).

signed_test_() ->
    [
        begin
            {ok, Suite} = fuin_suite:find(Number),
            {Private, Leaf} = leaf(Suite, Source),
            Signed = fuin_leaf_node:sign(Suite, Private, Leaf, {~"group", 3}),
            [
                ?_assert(
                    fuin_leaf_node:verify(
                        Suite,
                        fuin_leaf_node:sign(
                            Suite, Private, Leaf#{signature := ~"junk"}, {~"group", 3}
                        ),
                        {~"group", 3}
                    )
                ),
                ?_assertEqual(maps:without([signature], Leaf), maps:without([signature], Signed)),
                ?_assert(fuin_leaf_node:verify(Suite, Signed, {~"group", 3})),
                ?_assertNot(fuin_leaf_node:verify(Suite, Leaf, {~"group", 3})),
                ?_assertNot(
                    fuin_leaf_node:verify(
                        Suite, Signed#{credential := {basic, ~"mallory"}}, {~"group", 3}
                    )
                ),
                ?_assertEqual(Bound, not fuin_leaf_node:verify(Suite, Signed, {~"group", 4})),
                ?_assertEqual(Bound, not fuin_leaf_node:verify(Suite, Signed, {~"other", 3}))
            ]
        end
     || Number <- lists:seq(1, 7),
        {Source, Bound} <- [
            {update, true}, {{commit, ~"parent hash"}, true}, {{key_package, 1, 2}, false}
        ]
    ].

unbound_test() ->
    {ok, Suite} = fuin_suite:find(1),
    {Private, Leaf} = leaf(Suite, {key_package, 1, 2}),
    Signed = fuin_leaf_node:sign(Suite, Private, Leaf, none),
    ?assert(fuin_leaf_node:verify(Suite, Signed, none)),
    ?assert(fuin_leaf_node:verify(Suite, Signed, {~"group", 0})),
    {_, Update} = leaf(Suite, update),
    ?assertNot(fuin_leaf_node:verify(Suite, Update#{signature := ~"s"}, none)),
    {CommitKey, Commit} = leaf(Suite, {commit, ~"parent hash"}),
    Bound = fuin_leaf_node:sign(Suite, CommitKey, Commit, {~"group", 0}),
    ?assert(fuin_leaf_node:verify(Suite, Bound, {~"group", 0})),
    ?assertNot(fuin_leaf_node:verify(Suite, Bound, none)).

%% Section 7.3: what a leaf must be before it goes in a tree.
suits_test_() ->
    {ok, Suite} = fuin_suite:find(1),
    {Key, _} = fuin_hpke:derive_key_pair(Suite, ~"input keying material"),
    {_, Base} = leaf(Suite, {key_package, 10, 20}),
    Leaf = Base#{encryption_key := Key},
    #{capabilities := Capabilities} = Leaf,
    None = fuin_leaf_node:no_rules(),
    Required = fun(Extensions, Proposals, Credentials) ->
        None#{
            required := #{
                extensions => Extensions, proposals => Proposals, credentials => Credentials
            }
        }
    end,
    Able = Leaf#{
        capabilities := Capabilities#{
            extensions := [16#F001], proposals := [16#F002], credentials := [1, 16#F003]
        }
    },
    Certified = Leaf#{capabilities := Capabilities#{credentials := [1, 2]}},
    [
        ?_assertEqual(Expected, fuin_leaf_node:suits(Suite, Changed, Place, Rules))
     || {Expected, Changed, Place, Rules} <- [
            {ok, Leaf, key_package, None},
            {ok, Leaf, tree, None},
            {ok, Leaf#{source := update}, update, None},
            {ok, Leaf#{source := update}, tree, None},
            {ok, Leaf#{source := {commit, ~"hash"}}, commit, None},
            {ok, Leaf#{source := {commit, ~"hash"}}, tree, None},
            {{error, source}, Leaf, update, None},
            {{error, source}, Leaf, commit, None},
            {{error, source}, Leaf#{source := update}, key_package, None},
            {{error, source}, Leaf#{source := update}, commit, None},
            {{error, source}, Leaf#{source := {commit, ~"hash"}}, key_package, None},
            {{error, source}, Leaf#{source := {commit, ~"hash"}}, update, None},
            {{error, signature_key}, Leaf#{signature_key := <<0:256>>}, tree, None},
            {{error, signature_key}, Leaf#{signature_key := ~"not a key"}, key_package, None},
            {{error, signature_key}, Leaf#{signature_key := <<>>, source := update}, update, None},
            {{error, source}, Leaf#{signature_key := <<>>}, commit, None},
            {
                {error, signature_key},
                Leaf#{signature_key := <<>>, encryption_key := <<>>},
                tree,
                None
            },
            {{error, credential}, Leaf#{credential := {x509, [~"certificate"]}}, tree, None},
            {ok, Certified#{credential := {x509, [~"certificate"]}}, tree, None},
            {ok, Certified#{credential := {x509, [~"certificate", ~"issuer"]}}, tree, None},
            {ok, Certified, tree, None},
            {ok, Certified#{credential := {x509, chain(16)}}, tree, None},
            {
                {error, credential},
                Certified#{credential := {x509, chain(17)}},
                tree,
                None
            },
            {{error, credential}, Certified#{credential := {x509, []}}, tree, None},
            {{error, credential}, Certified#{credential := {x509, [<<>>]}}, tree, None},
            {
                {error, credential},
                Certified#{credential := {x509, [~"certificate", <<>>]}},
                tree,
                None
            },
            {
                ok,
                Leaf#{
                    credential := {x509, [~"certificate"]},
                    capabilities := Capabilities#{credentials := [2]}
                },
                tree,
                None
            },
            {
                {error, credential},
                Leaf#{capabilities := Capabilities#{credentials := []}},
                tree,
                None
            },
            {
                {error, credential},
                Leaf#{capabilities := Capabilities#{credentials := [2]}},
                tree,
                None
            },
            {ok, Leaf, tree, Required([1, 2, 3, 4, 5], [1, 2, 3, 4, 5, 6, 7], [1])},
            {{error, capabilities}, Leaf, tree, Required([0], [], [])},
            {{error, capabilities}, Leaf, tree, Required([6], [], [])},
            {{error, capabilities}, Leaf, tree, Required([], [0], [])},
            {{error, capabilities}, Leaf, tree, Required([], [8], [])},
            {{error, capabilities}, Leaf, tree, Required([], [], [2])},
            {ok, Able, tree, Required([16#F001], [16#F002], [16#F003])},
            {{error, capabilities}, Able, tree, Required([16#F001, 16#F004], [16#F002], [])},
            {{error, capabilities}, Able, tree, Required([16#F001], [16#F002, 16#F004], [])},
            {{error, capabilities}, Able, tree, Required([], [], [16#F003, 16#F004])},
            {ok, Able#{extensions := [{16#F001, ~"data"}]}, tree, None},
            {ok, Leaf#{extensions := [{2, ~"data"}]}, tree, None},
            {{error, extensions}, Leaf#{extensions := [{16#F001, ~"data"}]}, tree, None},
            {
                {error, extensions},
                Able#{extensions := [{16#F001, <<>>}, {16#F002, <<>>}]},
                tree,
                None
            },
            {ok, Leaf, key_package, None#{now := 10}},
            {ok, Leaf, key_package, None#{now := 20}},
            {{error, lifetime}, Leaf, key_package, None#{now := 9}},
            {{error, lifetime}, Leaf, key_package, None#{now := 21}},
            {{error, lifetime}, Leaf#{signature_key := <<>>}, key_package, None#{now := 21}},
            {ok, Leaf, tree, None#{now := 21}},
            {ok, Leaf, tree, None#{now := 9}},
            {ok, Leaf#{source := update}, update, None#{now := 21}},
            {ok, Leaf#{source := {commit, ~"hash"}}, commit, None#{now := 0}},
            {{error, invalid_key}, Leaf#{encryption_key := ~"encryption key"}, tree, None},
            {{error, invalid_key}, Leaf#{encryption_key := <<0:256>>}, tree, None}
        ]
    ].

%% The first thing wrong is the one named.
order_test() ->
    {ok, Suite} = fuin_suite:find(1),
    {_, Leaf} = leaf(Suite, {key_package, 10, 20}),
    Rules = (fuin_leaf_node:no_rules())#{now := 30},
    Wrong = Leaf#{credential := {x509, []}, extensions := [{16#F001, <<>>}]},
    ?assertEqual({error, credential}, fuin_leaf_node:suits(Suite, Wrong, update, Rules)),
    Basic = Wrong#{credential := {basic, ~"alice"}},
    ?assertEqual({error, extensions}, fuin_leaf_node:suits(Suite, Basic, update, Rules)),
    Plain = Basic#{extensions := []},
    ?assertEqual({error, source}, fuin_leaf_node:suits(Suite, Plain, update, Rules)),
    ?assertEqual({error, lifetime}, fuin_leaf_node:suits(Suite, Plain, key_package, Rules)),
    ?assertEqual(
        {error, invalid_key},
        fuin_leaf_node:suits(Suite, Plain, key_package, Rules#{now := 15})
    ).

%% Every member lists the credential type of every member.
typed_test_() ->
    {ok, Suite} = fuin_suite:find(1),
    {_, #{capabilities := Capabilities} = Plain} = leaf(Suite, {key_package, 10, 20}),
    Leaf = fun(Credential, Listed) ->
        Plain#{credential := Credential, capabilities := Capabilities#{credentials := Listed}}
    end,
    Basic = {basic, ~"alice"},
    Chain = {x509, [~"certificate"]},
    [
        ?_assertEqual(Expected, fuin_leaf_node:typed(Leaves))
     || {Expected, Leaves} <- [
            {ok, []},
            {ok, [Leaf(Basic, [1])]},
            {ok, [Leaf(Basic, [1]), Leaf(Basic, [1, 2])]},
            {ok, [Leaf(Chain, [2]), Leaf(Chain, [2, 1])]},
            {ok, [Leaf(Basic, [1, 2]), Leaf(Chain, [2, 1, 16#0A0A])]},
            {{error, credential}, [Leaf(Basic, [1]), Leaf(Chain, [1, 2])]},
            {{error, credential}, [Leaf(Basic, [1, 2]), Leaf(Chain, [2])]},
            {{error, credential}, [Leaf(Basic, [1, 2]), Leaf(Basic, [1, 2]), Leaf(Chain, [2])]},
            {{error, credential}, [Leaf(Basic, [])]},
            {{error, credential}, [Leaf({x509, []}, [1, 2])]}
        ]
    ].

kind_test_() ->
    [
        ?_assertEqual(basic, fuin_leaf_node:kind({basic, ~"alice"})),
        ?_assertEqual(x509, fuin_leaf_node:kind({x509, [~"certificate", ~"issuer"]})),
        ?_assertEqual(x509, fuin_leaf_node:kind({x509, chain(16)})),
        ?_assertEqual(none, fuin_leaf_node:kind({x509, chain(17)})),
        ?_assertEqual(none, fuin_leaf_node:kind({x509, []})),
        ?_assertEqual(none, fuin_leaf_node:kind({x509, [~"certificate", <<>>]}))
    ].

%% The count of leaves that come and go one at a time says what the walk over
%% all of them says.
census_test() ->
    {ok, Suite} = fuin_suite:find(1),
    Leaf = fun(Credential, Listed) ->
        {_, #{capabilities := Capabilities} = Base} = leaf(Suite, {key_package, 10, 20}),
        Base#{credential := Credential, capabilities := Capabilities#{credentials := Listed}}
    end,
    Chain = {x509, [~"certificate"]},
    Plain = Leaf({basic, ~"a"}, [1]),
    Versed = Leaf({basic, ~"b"}, [1, 2, 2]),
    Chained = Leaf(Chain, [2, 1]),
    Census = fuin_leaf_node:census([Versed, Versed]),
    {ok, Wide} = fuin_leaf_node:added(Census, Chained),
    ?assertEqual({error, credential}, fuin_leaf_node:added(Wide, Plain)),
    {ok, Narrow} = fuin_leaf_node:added(Census, Plain),
    ?assertEqual({error, credential}, fuin_leaf_node:added(Narrow, Chained)),
    ?assertEqual(Census, fuin_leaf_node:removed(Wide, Chained)),
    ?assertEqual(Census, fuin_leaf_node:removed(Narrow, Plain)),
    ?assertEqual(
        fuin_leaf_node:census([Versed, Chained]),
        fuin_leaf_node:removed(Wide, Versed)
    ),
    ?assertMatch({ok, _}, fuin_leaf_node:added(fuin_leaf_node:removed(Narrow, Plain), Chained)),
    ?assertEqual(
        {error, credential}, fuin_leaf_node:added(fuin_leaf_node:census([]), Leaf(Chain, [1]))
    ),
    ?assertEqual(
        {error, credential}, fuin_leaf_node:added(Census, Leaf({x509, []}, [1, 2]))
    ).

chain(Count) ->
    [~"one" || _ <- lists:seq(1, Count)].
