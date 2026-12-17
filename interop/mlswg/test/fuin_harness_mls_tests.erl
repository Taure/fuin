-module(fuin_harness_mls_tests).

-include_lib("eunit/include/eunit.hrl").

group_test_() ->
    [
        {timeout, 60, {name(Suite, Encrypt), ?_test(group(Suite, Encrypt))}}
     || Suite <- [1, 2, 3, 4, 5, 6, 7], Encrypt <- [false, true]
    ].

name(Suite, Encrypt) ->
    lists:flatten(io_lib:format("suite ~b, encrypted handshake ~s", [Suite, Encrypt])).

group(Suite, Encrypt) ->
    {#{state_id := Alice}, I1} = ok(
        create_group,
        #{
            group_id => ~"group",
            cipher_suite => Suite,
            encrypt_handshake => Encrypt,
            identity => ~"alice"
        },
        fuin_harness_mls:new()
    ),
    {#{transaction_id := Pending, key_package := KeyPackage}, I2} = ok(
        create_key_package, #{cipher_suite => Suite, identity => ~"bob"}, I1
    ),
    {#{proposal := Add}, I3} = ok(
        add_proposal, #{state_id => Alice, key_package => KeyPackage}, I2
    ),
    {#{}, I4} = ok(store_psk, psk(Alice), I3),
    {#{}, I5} = ok(store_psk, psk(Pending), I4),
    {#{proposal := Psk}, I6} = ok(external_psk_proposal, #{state_id => Alice, psk_id => ~"id"}, I5),
    {#{commit := _, welcome := Welcome, ratchet_tree := Tree}, I7} = ok(
        commit, #{state_id => Alice, by_reference => [Add, Psk], external_tree => true}, I6
    ),
    {#{state_id := Alice, epoch_authenticator := Authenticator}, I8} = ok(
        handle_pending_commit, #{state_id => Alice}, I7
    ),
    {#{state_id := Bob, epoch_authenticator := Authenticator}, I9} = ok(
        join_group,
        #{
            transaction_id => Pending,
            welcome => Welcome,
            encrypt_handshake => Encrypt,
            ratchet_tree => Tree
        },
        I8
    ),
    {{error, unknown_id}, I9} = fuin_harness_mls:call(store_psk, psk(Pending), I9),
    {#{ciphertext := Ciphertext}, I10} = ok(
        protect, #{state_id => Bob, authenticated_data => ~"aad", plaintext => ~"hello"}, I9
    ),
    {#{authenticated_data := ~"aad", plaintext := ~"hello"}, I11} = ok(
        unprotect, #{state_id => Alice, ciphertext => Ciphertext}, I10
    ),
    {#{ciphertext := Late}, I11a} = ok(
        protect, #{state_id => Alice, authenticated_data => <<>>, plaintext => ~"late"}, I11
    ),
    {#{proposal := Update}, I12} = ok(update_proposal, #{state_id => Bob}, I11a),
    {#{proposal := Resumption}, I13} = ok(
        resumption_psk_proposal, #{state_id => Bob, epoch_id => 1}, I12
    ),
    Extensions = [#{extension_type => 3, extension_data => <<0, 0, 0>>}],
    {#{commit := Commit, welcome := <<>>, ratchet_tree := <<>>}, I14} = ok(
        commit,
        #{
            state_id => Alice,
            by_reference => [Update, Resumption],
            by_value => [
                #{proposal_type => ~"groupContextExtensions", extensions => Extensions}
            ],
            force_path => true
        },
        I13
    ),
    {#{epoch_authenticator := Next}, I15} = ok(handle_pending_commit, #{state_id => Alice}, I14),
    ?assertNotEqual(Authenticator, Next),
    {#{state_id := Bob, epoch_authenticator := Next}, I16} = ok(
        handle_commit, #{state_id => Bob, proposal => [Update, Resumption], commit => Commit}, I15
    ),
    {#{authenticated_data := <<>>, plaintext := ~"late"}, I16a} = ok(
        unprotect, #{state_id => Bob, ciphertext => Late}, I16
    ),
    {{error, used}, I16a} = fuin_harness_mls:call(
        unprotect, #{state_id => Bob, ciphertext => Late}, I16a
    ),
    {{error, message}, I16a} = fuin_harness_mls:call(
        unprotect, #{state_id => Bob, ciphertext => Commit}, I16a
    ),
    {#{state_auth_secret := Next}, I16a} = ok(state_auth, #{state_id => Bob}, I16a),
    Export = #{label => ~"label", context => ~"context", key_length => 32},
    {#{exported_secret := Secret}, I16a} = ok(export, Export#{state_id => Alice}, I16a),
    {#{exported_secret := Secret}, I16a} = ok(export, Export#{state_id => Bob}, I16a),
    ?assertEqual(32, byte_size(Secret)),
    {#{proposal := Remove}, I17} = ok(
        remove_proposal, #{state_id => Alice, removed_id => ~"bob"}, I16a
    ),
    {#{commit := Last}, I18} = ok(commit, #{state_id => Alice, by_reference => [Remove]}, I17),
    {{error, removed}, I18} = fuin_harness_mls:call(
        handle_commit, #{state_id => Bob, proposal => [Remove], commit => Last}, I18
    ),
    {#{}, I19} = ok(free, #{state_id => Bob}, I18),
    {{error, unknown_id}, I19} = fuin_harness_mls:call(state_auth, #{state_id => Bob}, I19).

refused_test() ->
    Items = fuin_harness_mls:new(),
    ?assertEqual(
        {{error, unsupported}, Items},
        fuin_harness_mls:call(create_key_package, #{cipher_suite => 8, identity => ~"a"}, Items)
    ),
    ?assertEqual(
        {{error, unknown_id}, Items},
        fuin_harness_mls:call(commit, #{state_id => 1}, Items)
    ),
    {{crash, Where}, Items} = fuin_harness_mls:call(create_group, #{}, Items),
    ?assertEqual(~"error in fuin_harness_mls:done/3", Where),
    ?assertEqual(
        {{crash, ~"error in fuin_harness_mls:done/3"}, Items},
        fuin_harness_mls:call(no_such_call, #{}, Items)
    ).

names_test() ->
    Items = fuin_harness_mls:new(),
    ?assertEqual({{ok, #{name => ~"fuin"}}, Items}, fuin_harness_mls:call(name, #{}, Items)),
    {{ok, #{ciphersuites := Suites}}, Items} =
        fuin_harness_mls:call(supported_ciphersuites, #{}, Items),
    ?assertEqual([1, 2, 3, 4, 5, 6, 7], Suites).

psk(Id) ->
    #{state_or_transaction_id => Id, psk_id => ~"id", psk_secret => ~"secret"}.

ok(Name, Request, Items) ->
    case fuin_harness_mls:call(Name, Request, Items) of
        {{ok, Response}, Items1} -> {Response, Items1};
        {Other, _} -> error({Name, Other})
    end.
