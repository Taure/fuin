-module(fuin_key_schedule_tests).

-include_lib("eunit/include/eunit.hrl").

schedule_test_() ->
    [
        {integer_to_list(fuin_vectors:int(V, ~"cipher_suite")), ?_test(schedule(V))}
     || V <- fuin_vectors:load("key-schedule")
    ].

schedule(V) ->
    Suite = fuin_vectors:suite(V),
    epochs(
        Suite,
        fuin_vectors:hex(V, ~"group_id"),
        fuin_vectors:hex(V, ~"initial_init_secret"),
        lists:enumerate(0, fuin_vectors:list(V, ~"epochs"))
    ).

epochs(_, _, _, []) ->
    ok;
epochs(#{id := Id} = Suite, GroupId, Init, [{Number, E} | Rest]) ->
    Context = fuin_encode:group_context(#{
        version => 1,
        cipher_suite => Id,
        group_id => GroupId,
        epoch => Number,
        tree_hash => fuin_vectors:hex(E, ~"tree_hash"),
        confirmed_transcript_hash => fuin_vectors:hex(E, ~"confirmed_transcript_hash"),
        extensions => []
    }),
    ?assertEqual(fuin_vectors:hex(E, ~"group_context"), Context),
    Psk = fuin_vectors:hex(E, ~"psk_secret"),
    Joiner = fuin_key_schedule:joiner(
        Suite, Init, fuin_vectors:hex(E, ~"commit_secret"), Context
    ),
    ?assertEqual(fuin_vectors:hex(E, ~"joiner_secret"), Joiner),
    ?assertEqual(
        fuin_vectors:hex(E, ~"welcome_secret"), fuin_key_schedule:welcome(Suite, Joiner, Psk)
    ),
    Epoch =
        #{init := Next, exporter := Exporter, external := External} =
        fuin_key_schedule:epoch(Suite, Joiner, Psk, Context),
    ?assertEqual(
        #{
            init => fuin_vectors:hex(E, ~"init_secret"),
            sender_data => fuin_vectors:hex(E, ~"sender_data_secret"),
            encryption => fuin_vectors:hex(E, ~"encryption_secret"),
            exporter => fuin_vectors:hex(E, ~"exporter_secret"),
            external => fuin_vectors:hex(E, ~"external_secret"),
            confirmation => fuin_vectors:hex(E, ~"confirmation_key"),
            membership => fuin_vectors:hex(E, ~"membership_key"),
            resumption => fuin_vectors:hex(E, ~"resumption_psk"),
            authentication => fuin_vectors:hex(E, ~"epoch_authenticator")
        },
        Epoch
    ),
    {Public, _} = fuin_key_schedule:external_key_pair(Suite, External),
    ?assertEqual(fuin_vectors:hex(E, ~"external_pub"), Public),
    {ok, KemOutput, Way} = fuin_key_schedule:init_to(Suite, Public),
    ?assertEqual(fuin_suite:nh(Suite), byte_size(Way)),
    ?assertEqual({ok, Way}, fuin_key_schedule:init_from(Suite, External, KemOutput)),
    ?assertNotEqual({ok, Way}, fuin_key_schedule:init_from(Suite, Next, KemOutput)),
    ?assertEqual({error, invalid_key}, fuin_key_schedule:init_from(Suite, External, <<>>)),
    ?assertEqual({error, invalid_key}, fuin_key_schedule:init_to(Suite, <<>>)),
    ?assertError(
        badarg, apply(fuin_key_schedule, init_from, [Suite, not_a_secret, KemOutput])
    ),
    X = fuin_vectors:map(E, ~"exporter"),
    ?assertEqual(
        fuin_vectors:hex(X, ~"secret"),
        fuin_key_schedule:exporter(
            Suite,
            Exporter,
            fuin_vectors:text(X, ~"label"),
            fuin_vectors:hex(X, ~"context"),
            fuin_vectors:int(X, ~"length")
        )
    ),
    epochs(Suite, GroupId, Next, Rest).

psk_test_() ->
    [
        {
            lists:flatten(
                io_lib:format("~p ~p", [
                    fuin_vectors:int(V, ~"cipher_suite"), length(fuin_vectors:list(V, ~"psks"))
                ])
            ),
            ?_test(psk(V))
        }
     || V <- fuin_vectors:load("psk_secret")
    ].

psk(V) ->
    Psks = [
        {
            {external, fuin_vectors:hex(P, ~"psk_id"), fuin_vectors:hex(P, ~"psk_nonce")},
            fuin_vectors:hex(P, ~"psk")
        }
     || P <- fuin_vectors:list(V, ~"psks")
    ],
    ?assertEqual(
        fuin_vectors:hex(V, ~"psk_secret"),
        fuin_key_schedule:psk_secret(fuin_vectors:suite(V), Psks)
    ).

no_psk_test_() ->
    [
        ?_assertEqual(binary:copy(<<0>>, Size), fuin_key_schedule:psk_secret(suite(Id), []))
     || {Id, Size} <- [{1, 32}, {7, 48}, {4, 64}]
    ].

sender_data_test_() ->
    [
        {integer_to_list(fuin_vectors:int(V, ~"cipher_suite")), ?_test(sender_data(V))}
     || V <- fuin_vectors:load("secret-tree")
    ].

sender_data(V) ->
    T = fuin_vectors:map(V, ~"sender_data"),
    ?assertEqual(
        {fuin_vectors:hex(T, ~"key"), fuin_vectors:hex(T, ~"nonce")},
        fuin_key_schedule:sender_data(
            fuin_vectors:suite(V),
            fuin_vectors:hex(T, ~"sender_data_secret"),
            fuin_vectors:hex(T, ~"ciphertext")
        )
    ).

sample_test() ->
    Suite = suite(1),
    Secret = binary:copy(<<7>>, 32),
    Long = binary:copy(<<1>>, 40),
    ?assertEqual(
        fuin_key_schedule:sender_data(Suite, Secret, binary:part(Long, 0, 32)),
        fuin_key_schedule:sender_data(Suite, Secret, Long)
    ),
    ?assertNotEqual(
        fuin_key_schedule:sender_data(Suite, Secret, binary:part(Long, 0, 31)),
        fuin_key_schedule:sender_data(Suite, Secret, Long)
    ),
    ?assertMatch(
        {<<_:16/binary>>, <<_:12/binary>>}, fuin_key_schedule:sender_data(Suite, Secret, <<>>)
    ).

psk_count_test() ->
    Suite = suite(1),
    Psk = binary:copy(<<1>>, 32),
    ?assertMatch(
        <<_:32/binary>>,
        fuin_key_schedule:psk_secret(Suite, [
            {{external, <<>>, <<>>}, Psk}
         || _ <- lists:seq(1, 65535)
        ])
    ),
    ?assertError(
        badarg,
        fuin_key_schedule:psk_secret(Suite, [
            {{external, <<>>, <<>>}, Psk}
         || _ <- lists:seq(1, 65536)
        ])
    ).

check_confirmation_tag_test() ->
    Suite = suite(1),
    Tag = fuin_key_schedule:confirmation_tag(Suite, ~"confirmation key", ~"confirmed hash"),
    ?assert(
        fuin_key_schedule:check_confirmation_tag(
            Suite, ~"confirmation key", ~"confirmed hash", Tag
        )
    ),
    ?assertNot(
        fuin_key_schedule:check_confirmation_tag(
            Suite, ~"confirmation kez", ~"confirmed hash", Tag
        )
    ),
    ?assertNot(
        fuin_key_schedule:check_confirmation_tag(
            Suite, ~"confirmation key", ~"confirmed hasi", Tag
        )
    ),
    ?assertNot(
        fuin_key_schedule:check_confirmation_tag(
            Suite, ~"confirmation key", ~"confirmed hash", binary:part(Tag, 0, 31)
        )
    ).

confirmation_tag_test_() ->
    [
        ?_assertEqual(
            crypto:mac(hmac, Hash, ~"confirmation key", ~"confirmed hash"),
            fuin_key_schedule:confirmation_tag(suite(Id), ~"confirmation key", ~"confirmed hash")
        )
     || {Id, Hash} <- [{1, sha256}, {7, sha384}, {4, sha512}]
    ].

no_secret_in_trace_test_() ->
    Secret = ~"SECRETSECRETSECRETSECRETSECRETSE",
    [
        ?_test(
            begin
                {_, Trace} = fuin_vectors:trace(fuin_key_schedule, Function, Args),
                ?assertEqual(nomatch, binary:match(Trace, Secret))
            end
        )
     || {Function, Args} <- [
            {joiner, [#{}, Secret, Secret, ~"context"]},
            {welcome, [#{}, Secret, Secret]},
            {epoch, [#{}, Secret, Secret, ~"context"]},
            {check_confirmation_tag, [#{}, Secret, ~"hash", ~"tag"]},
            {confirmation_tag, [#{}, Secret, ~"hash"]},
            {sender_data, [suite(1), Secret, not_a_ciphertext]}
        ]
    ].

psk_trace_test_() ->
    Secret = ~"SECRETSECRETSECRETSECRETSECRETSE",
    Id = {external, <<>>, <<>>},
    [
        ?_assertEqual(badarg, fuin_vectors:bare(fuin_key_schedule, psk_secret, [suite(1), Psks]))
     || Psks <- [
            [{not_an_id, Secret}],
            [{Secret, Id}],
            [{{resumption, Secret, <<>>, 1, <<>>}, Secret}],
            [{{external, bad, <<>>}, Secret}],
            [{Id, Secret}, {{external, bad, <<>>}, Secret}],
            [{Id, not_a_psk}],
            [Secret],
            apply(erlang, '++', [[{Id, Secret}], improper]),
            {Id, Secret},
            Secret
        ]
    ].

suite(Id) ->
    {ok, Suite} = fuin_suite:find(Id),
    Suite.
