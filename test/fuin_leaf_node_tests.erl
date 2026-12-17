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
