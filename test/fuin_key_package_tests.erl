-module(fuin_key_package_tests).

-include_lib("eunit/include/eunit.hrl").

suite(Id) ->
    {ok, Suite} = fuin_suite:find(Id),
    Suite.

made(Suite) ->
    fuin_key_package:new(Suite, fuin_suite:key_pair(Suite), ~"alice", {100, 200}).

%% A key package made here is one this library accepts, for every suite, and
%% survives the wire.
new_test_() ->
    [
        {integer_to_list(Id), fun() ->
            Suite = suite(Id),
            {KeyPackage, Private} = made(Suite),
            #{init := Init, encryption := Encryption, signature := Signature} = Private,
            #{
                version := 1,
                cipher_suite := Id,
                init_key := InitKey,
                leaf_node := #{
                    encryption_key := LeafKey,
                    signature_key := SignatureKey,
                    credential := {basic, ~"alice"},
                    capabilities := #{cipher_suites := [Id], credentials := [1], versions := [1]},
                    source := {key_package, 100, 200}
                }
            } = KeyPackage,
            ?assertEqual(InitKey, fuin_hpke:public(Suite, Init)),
            ?assertEqual(LeafKey, fuin_hpke:public(Suite, Encryption)),
            ?assertNotEqual(InitKey, LeafKey),
            ?assert(
                fuin_suite:verify(
                    Suite, SignatureKey, ~"message", fuin_suite:sign(Suite, Signature, ~"message")
                )
            ),
            ?assertEqual(ok, fuin_key_package:check(Suite, KeyPackage, fuin_leaf_node:no_rules())),
            {ok, {key_package, Decoded}} = fuin_decode:message(
                fuin_encode:message({key_package, KeyPackage})
            ),
            ?assertEqual(KeyPackage, Decoded),
            ?assertEqual(
                fuin_crypto:key_package_ref(Suite, fuin_encode:key_package(KeyPackage)),
                fuin_key_package:ref(Suite, KeyPackage)
            ),
            {Other, _} = made(Suite),
            ?assertNotEqual(
                fuin_key_package:ref(Suite, KeyPackage), fuin_key_package:ref(Suite, Other)
            )
        end}
     || Id <- lists:seq(1, 7)
    ].

%% Section 10.1, one way to fail at a time.
check_test_() ->
    Suite = suite(1),
    {KeyPackage, _} = made(Suite),
    {Other, _} = made(Suite),
    #{leaf_node := Leaf, init_key := InitKey, signature := Signature} = KeyPackage,
    #{leaf_node := OtherLeaf} = Other,
    Rules = fuin_leaf_node:no_rules(),
    <<First, Rest/binary>> = Signature,
    [
        ?_assertEqual({error, Reason}, fuin_key_package:check(Suite, Changed, Rules))
     || {Reason, Changed} <- [
            {version, KeyPackage#{version := 2}},
            {version, KeyPackage#{version := 0}},
            {cipher_suite, KeyPackage#{cipher_suite := 3}},
            {source, KeyPackage#{leaf_node := Leaf#{source := update}}},
            {invalid_key, KeyPackage#{init_key := maps:get(encryption_key, Leaf)}},
            {invalid_key, KeyPackage#{init_key := <<0:256>>}},
            {invalid_key, KeyPackage#{init_key := ~"short"}},
            {signature, KeyPackage#{leaf_node := Leaf#{credential := {basic, ~"bob"}}}},
            {signature, KeyPackage#{leaf_node := OtherLeaf}},
            {signature, KeyPackage#{init_key := maps:get(init_key, Other)}},
            {signature, KeyPackage#{extensions := [{7, ~"data"}]}},
            {signature, KeyPackage#{signature := <<(First bxor 1), Rest/binary>>}},
            {signature, KeyPackage#{signature := <<>>}}
        ]
    ] ++
        [
            ?_assertEqual(
                {error, cipher_suite}, fuin_key_package:check(suite(3), KeyPackage, Rules)
            ),
            ?_assertEqual(
                {error, lifetime}, fuin_key_package:check(Suite, KeyPackage, Rules#{now := 99})
            ),
            ?_assertEqual(
                {error, lifetime}, fuin_key_package:check(Suite, KeyPackage, Rules#{now := 201})
            ),
            ?_assertEqual(ok, fuin_key_package:check(Suite, KeyPackage, Rules#{now := 100})),
            ?_assertEqual(ok, fuin_key_package:check(Suite, KeyPackage, Rules#{now := 200})),
            ?_assertEqual(
                {error, capabilities},
                fuin_key_package:check(Suite, KeyPackage, Rules#{
                    required := #{extensions => [], proposals => [], credentials => [2]}
                })
            ),
            ?_assertNotEqual(InitKey, maps:get(init_key, Other))
        ].

%% The leaf has a signature of its own, and the one over the key package does
%% not stand in for it.
leaf_test() ->
    Suite = suite(1),
    {KeyPackage, #{signature := Private}} = made(Suite),
    #{leaf_node := Leaf} = KeyPackage,
    Changed = KeyPackage#{leaf_node := Leaf#{credential := {basic, ~"bob"}}},
    Signed = Changed#{
        signature := fuin_crypto:sign_with_label(
            Suite, Private, ~"KeyPackageTBS", fuin_encode:key_package_tbs(Changed)
        )
    },
    ?assertEqual(
        {error, signature}, fuin_key_package:check(Suite, Signed, fuin_leaf_node:no_rules())
    ).

%% The private signature key is a secret, and so nothing of a call that fails
%% reaches the exception.
bare_test_() ->
    Suite = suite(1),
    Pair = fuin_suite:key_pair(Suite),
    [
        ?_assertEqual(badarg, fuin_vectors:bare(fuin_key_package, new, Args))
     || Args <- [
            [#{}, Pair, ~"alice", {0, 1}],
            [Suite, not_a_pair, ~"alice", {0, 1}],
            [Suite, {~"public", ~"private"}, ~"alice", {0, 1}],
            [Suite, Pair, not_a_name, {0, 1}],
            [Suite, Pair, ~"alice", never],
            [Suite, Pair, ~"alice", {-1, 1}],
            [Suite, Pair, ~"alice", {0, 1 bsl 64}]
        ]
    ].

%% A key package with the credential given whole, and the types it lists.
credential_test_() ->
    Suite = suite(1),
    Pair = fuin_suite:key_pair(Suite),
    Chain = {x509, [~"certificate", ~"issuer"]},
    New = fun(Credential, Opts) ->
        {
            #{leaf_node := #{credential := Held, capabilities := #{credentials := Listed}}} =
                KeyPackage,
            _
        } =
            fuin_key_package:new(Suite, Pair, Credential, {100, 200}, Opts),
        ok = fuin_key_package:check(Suite, KeyPackage, fuin_leaf_node:no_rules()),
        {ok, {key_package, KeyPackage}} = fuin_decode:message(
            fuin_encode:message({key_package, KeyPackage})
        ),
        {Held, Listed}
    end,
    Wrong = fun(Credential, Opts) ->
        ?_assertError(
            badarg, apply(fuin_key_package, new, [Suite, Pair, Credential, {100, 200}, Opts])
        )
    end,
    [
        ?_assertEqual({Chain, [2]}, New(Chain, #{})),
        ?_assertEqual({Chain, [1, 2]}, New(Chain, #{credentials => [x509, basic]})),
        ?_assertEqual({{basic, ~"alice"}, [1]}, New({basic, ~"alice"}, #{})),
        ?_assertEqual(
            {{basic, ~"alice"}, [1, 2]},
            New({basic, ~"alice"}, #{credentials => [basic, x509, basic]})
        ),
        Wrong(Chain, #{credentials => [basic]}),
        Wrong({basic, ~"alice"}, #{credentials => [x509]}),
        Wrong(Chain, #{credentials => []}),
        Wrong(Chain, #{credentials => [x509, other]}),
        Wrong(Chain, #{credentials => x509}),
        Wrong(Chain, #{types => [x509]}),
        ?_assertMatch({{x509, [_ | _]}, [2]}, New({x509, chain(16)}, #{})),
        Wrong({x509, chain(17)}, #{}),
        Wrong({x509, []}, #{}),
        Wrong({x509, [<<>>]}, #{}),
        Wrong({x509, [~"certificate", not_a_certificate]}, #{}),
        Wrong({x509, ~"certificate"}, #{}),
        Wrong({basic, alice}, #{}),
        Wrong(~"alice", #{}),
        Wrong(Chain, [])
    ].

chain(Count) ->
    [~"one" || _ <- lists:seq(1, Count)].

%% A signature key the suite does not take, for its encoding or as an Ed25519
%% key of small order, is told apart from a signature that does not hold.
miscoded_test_() ->
    [
        ?_assertEqual(
            {error, signature_key},
            fuin_key_package:check(suite(Id), miscoded(suite(Id)), fuin_leaf_node:no_rules())
        )
     || Id <- [2, 5, 7]
    ] ++
        [
            ?_test(begin
                {#{leaf_node := Leaf} = KeyPackage, _} = made(suite(Id)),
                ?assertEqual(
                    {error, signature_key},
                    fuin_key_package:check(
                        suite(Id),
                        KeyPackage#{leaf_node := Leaf#{signature_key := Key}},
                        fuin_leaf_node:no_rules()
                    )
                )
            end)
         || {Id, Key} <- [{1, <<0:256>>}, {1, <<>>}, {4, <<0:256>>}, {2, <<4, 0:256>>}]
        ].

%% A key package whose ECDSA signature key is a compressed point.
miscoded(Suite) ->
    {#{leaf_node := #{signature_key := <<4, Point/binary>>} = Leaf} = KeyPackage, _} = made(Suite),
    Half = byte_size(Point) div 2,
    <<X:Half/binary, Y:Half/binary>> = Point,
    KeyPackage#{leaf_node := Leaf#{signature_key := <<(2 + binary:last(Y) band 1), X/binary>>}}.
