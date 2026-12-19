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
        protect, #{state_id => Alice, authenticated_data => ~"", plaintext => ~"late"}, I11
    ),
    {#{proposal := Update}, I12} = ok(update_proposal, #{state_id => Bob}, I11a),
    {#{proposal := Resumption}, I13} = ok(
        resumption_psk_proposal, #{state_id => Bob, epoch_id => 1}, I12
    ),
    Extensions = [#{extension_type => 3, extension_data => <<0, 0, 0>>}],
    {#{commit := Commit, welcome := ~"", ratchet_tree := ~""}, I14} = ok(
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
    {#{authenticated_data := ~"", plaintext := ~"late"}, I16a} = ok(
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

wire_test_() ->
    [
        ?_test(wire(Encrypt, Ours, Theirs))
     || {Encrypt, Ours, Theirs} <- [
            {false, public_message, private_message},
            {true, private_message, public_message}
        ]
    ].

wire(Encrypt, Ours, Theirs) ->
    {Alice, Bob, I1} = pair(Encrypt, Encrypt),
    {#{proposal := Proposal}, I2} = ok(update_proposal, #{state_id => Bob}, I1),
    ?assertMatch({ok, {Ours, _}}, fuin_decode:message(Proposal)),
    {#{commit := Commit}, I3} = ok(commit, #{state_id => Alice, by_reference => [Proposal]}, I2),
    ?assertMatch({ok, {Ours, _}}, fuin_decode:message(Commit)),
    {_, Other, I4} = pair(not Encrypt, not Encrypt),
    {#{proposal := Wrong}, _} = ok(update_proposal, #{state_id => Other}, I4),
    ?assertMatch({ok, {Theirs, _}}, fuin_decode:message(Wrong)),
    ?assertEqual(
        {{error, wire}, I3},
        fuin_harness_mls:call(handle_commit, #{state_id => Bob, commit => Wrong}, I3)
    ),
    ?assertEqual(
        {{error, wire}, I3},
        fuin_harness_mls:call(
            handle_commit, #{state_id => Bob, proposal => [Wrong], commit => Commit}, I3
        )
    ).

external_tree_test() ->
    Items = fuin_harness_mls:new(),
    {#{state_id := Alice}, I1} = ok(create_group, group(false), Items),
    {#{transaction_id := Bob, key_package := KeyPackage}, I2} = ok(
        create_key_package, #{cipher_suite => 1, identity => ~"bob"}, I1
    ),
    Add = #{proposal_type => ~"add", key_package => KeyPackage},
    {#{welcome := Welcome, ratchet_tree := Tree}, I3} = ok(
        commit, #{state_id => Alice, by_value => [Add], external_tree => true}, I2
    ),
    Join = #{transaction_id => Bob, welcome => Welcome, encrypt_handshake => false},
    ?assertEqual({{error, no_tree}, I3}, fuin_harness_mls:call(join_group, Join, I3)),
    {#{state_id := _}, _} = ok(join_group, Join#{ratchet_tree => Tree}, I3).

by_value_test() ->
    {Alice, Bob, I1} = pair(true, true),
    {#{}, I2} = ok(store_psk, psk(Alice), I1),
    {#{}, I3} = ok(store_psk, psk(Bob), I2),
    {#{transaction_id := _, key_package := KeyPackage}, I4} = ok(
        create_key_package, #{cipher_suite => 1, identity => ~"carol"}, I3
    ),
    {#{commit := Commit}, I5} = ok(
        commit,
        #{
            state_id => Alice,
            by_value => [
                #{proposal_type => ~"add", key_package => KeyPackage},
                #{proposal_type => ~"externalPSK", psk_id => ~"id"}
            ]
        },
        I4
    ),
    {#{epoch_authenticator := Next}, I6} = ok(handle_pending_commit, #{state_id => Alice}, I5),
    {#{epoch_authenticator := Next}, I7} = ok(
        handle_commit, #{state_id => Bob, commit => Commit}, I6
    ),
    {#{commit := Last}, I8} = ok(
        commit,
        #{
            state_id => Bob,
            by_value => [
                #{proposal_type => ~"remove", removed_id => ~"carol"},
                #{proposal_type => ~"resumptionPSK", epoch_id => 2}
            ]
        },
        I7
    ),
    {#{epoch_authenticator := End}, I9} = ok(handle_pending_commit, #{state_id => Bob}, I8),
    {#{epoch_authenticator := End}, I10} = ok(
        handle_commit, #{state_id => Alice, commit => Last}, I9
    ),
    ?assertEqual(
        {{error, unsupported}, I10},
        fuin_harness_mls:call(
            commit, #{state_id => Alice, by_value => [#{proposal_type => ~"reinit"}]}, I10
        )
    ),
    ?assertEqual(
        {{error, not_a_member}, I10},
        fuin_harness_mls:call(remove_proposal, #{state_id => Alice, removed_id => ~"carol"}, I10)
    ).

late_test() ->
    {Alice, Bob, I1} = pair(false, false),
    {#{ciphertext := Late}, I2} = ok(
        protect, #{state_id => Alice, authenticated_data => ~"", plaintext => ~"late"}, I1
    ),
    I3 = moved(Alice, Bob, I2),
    I4 = moved(Alice, Bob, I3),
    ?assertEqual(
        {{error, epoch}, I4},
        fuin_harness_mls:call(unprotect, #{state_id => Bob, ciphertext => Late}, I4)
    ).

moved(Alice, Bob, Items) ->
    {#{commit := Commit}, I1} = ok(commit, #{state_id => Alice}, Items),
    {#{}, I2} = ok(handle_pending_commit, #{state_id => Alice}, I1),
    {#{}, I3} = ok(handle_commit, #{state_id => Bob, commit => Commit}, I2),
    I3.

pair(EncryptAlice, EncryptBob) ->
    {#{state_id := Alice}, I1} = ok(create_group, group(EncryptAlice), fuin_harness_mls:new()),
    {#{transaction_id := Pending, key_package := KeyPackage}, I2} = ok(
        create_key_package, #{cipher_suite => 1, identity => ~"bob"}, I1
    ),
    Add = #{proposal_type => ~"add", key_package => KeyPackage},
    {#{welcome := Welcome}, I3} = ok(commit, #{state_id => Alice, by_value => [Add]}, I2),
    {#{}, I4} = ok(handle_pending_commit, #{state_id => Alice}, I3),
    {#{state_id := Bob}, I5} = ok(
        join_group,
        #{transaction_id => Pending, welcome => Welcome, encrypt_handshake => EncryptBob},
        I4
    ),
    {Alice, Bob, I5}.

group(Encrypt) ->
    #{
        group_id => ~"group",
        cipher_suite => 1,
        encrypt_handshake => Encrypt,
        identity => ~"alice"
    }.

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

%% Someone comes in by a commit of its own, with a PSK, then again in place
%% of the leaf it had, with the tree beside the GroupInfo.
outside_test_() ->
    [
        {timeout, 60, {name(Suite, Encrypt), ?_test(outside(Suite, Encrypt))}}
     || Suite <- [1, 2, 3, 4, 5, 6, 7], Encrypt <- [false, true]
    ].

outside(Suite, Encrypt) ->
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
    {#{}, I2} = ok(store_psk, psk(Alice), I1),
    {#{group_info := GroupInfo, ratchet_tree := ~""}, I3} = ok(
        group_info, #{state_id => Alice}, I2
    ),
    Join = #{
        group_info => GroupInfo, encrypt_handshake => Encrypt, identity => ~"bob"
    },
    Psk = #{psk_id => ~"id", psk_secret => ~"secret"},
    {#{state_id := Bob, commit := Commit, epoch_authenticator := Authenticator}, I4} = ok(
        external_join, Join#{psks => [Psk]}, I3
    ),
    {#{commit := Wrong}, Other} = ok(
        external_join, Join#{psks => [Psk#{psk_secret := ~"another"}]}, I4
    ),
    {{error, confirmation_tag}, Other} = fuin_harness_mls:call(
        handle_commit, #{state_id => Alice, commit => Wrong}, Other
    ),
    {#{state_id := Alice, epoch_authenticator := Authenticator}, I5} = ok(
        handle_commit, #{state_id => Alice, commit => Commit}, I4
    ),
    {#{ciphertext := Ciphertext}, I6} = ok(
        protect, #{state_id => Bob, authenticated_data => ~"", plaintext => ~"hello"}, I5
    ),
    {#{plaintext := ~"hello"}, I7} = ok(
        unprotect, #{state_id => Alice, ciphertext => Ciphertext}, I6
    ),
    {#{group_info := Bare, ratchet_tree := Tree}, I8} = ok(
        group_info, #{state_id => Alice, external_tree => true}, I7
    ),
    ?assertNotEqual(~"", Tree),
    {{error, no_tree}, I8} = fuin_harness_mls:call(
        external_join, Join#{group_info := Bare, remove_prior => true}, I8
    ),
    {{error, not_a_member}, I8} = fuin_harness_mls:call(
        external_join,
        Join#{group_info := Bare, ratchet_tree => Tree, identity := ~"carol", remove_prior => true},
        I8
    ),
    {{error, message}, I8} = fuin_harness_mls:call(external_join, Join#{group_info := Commit}, I8),
    {#{state_id := Again, commit := Second, epoch_authenticator := Next}, I9} = ok(
        external_join, Join#{group_info := Bare, ratchet_tree => Tree, remove_prior => true}, I8
    ),
    ?assertNotEqual(Bob, Again),
    {#{state_id := Alice, epoch_authenticator := Next}, I10} = ok(
        handle_commit, #{state_id => Alice, commit => Second}, I9
    ),
    {{error, removed}, I10} = fuin_harness_mls:call(
        handle_commit, #{state_id => Bob, commit => Second}, I10
    ),
    {#{proposal := Update}, I11} = ok(update_proposal, #{state_id => Again}, I10),
    {#{commit := Third}, I12} = ok(commit, #{state_id => Alice, by_reference => [Update]}, I11),
    {#{epoch_authenticator := Last}, I13} = ok(handle_pending_commit, #{state_id => Alice}, I12),
    {#{epoch_authenticator := Last}, _} = ok(
        handle_commit, #{state_id => Again, commit => Third, proposal => [Update]}, I13
    ).

proposed_test_() ->
    [
        {timeout, 60, {name(Suite, Encrypt), ?_test(proposed(Suite, Encrypt))}}
     || Suite <- [1, 2, 3, 4, 5, 6, 7], Encrypt <- [false, true]
    ].

%% An external signer is listed, adds one and removes one, and someone asks to
%% be added and is.
proposed(Suite, Encrypt) ->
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
    {#{signer_id := Signer, external_sender := Sender}, I2} = ok(
        create_external_signer, #{cipher_suite => Suite, identity => ~"ds"}, I1
    ),
    {#{proposal := Listed, signer_index := 0}, I3} = ok(
        add_external_signer, #{state_id => Alice, external_sender => Sender}, I2
    ),
    {#{}, I4} = ok(commit, #{state_id => Alice, by_reference => [Listed]}, I3),
    {#{}, I5} = ok(handle_pending_commit, #{state_id => Alice}, I4),
    {#{group_info := Info, ratchet_tree := Tree}, I6} = ok(
        group_info, #{state_id => Alice, external_tree => true}, I5
    ),
    {#{transaction_id := Pending, key_package := KeyPackage}, I7} = ok(
        create_key_package, #{cipher_suite => Suite, identity => ~"bob"}, I6
    ),
    {#{proposal := Add}, I8} = ok(
        external_signer_proposal,
        #{
            signer_id => Signer,
            group_info => Info,
            ratchet_tree => Tree,
            description => #{proposal_type => ~"add", key_package => KeyPackage}
        },
        I7
    ),
    {#{welcome := Welcome}, I9} = ok(commit, #{state_id => Alice, by_reference => [Add]}, I8),
    {#{epoch_authenticator := Second}, I10} = ok(handle_pending_commit, #{state_id => Alice}, I9),
    {#{state_id := Bob, epoch_authenticator := Second}, I11} = ok(
        join_group,
        #{transaction_id => Pending, welcome => Welcome, encrypt_handshake => Encrypt},
        I10
    ),
    {#{group_info := Open}, I12} = ok(group_info, #{state_id => Alice}, I11),
    {#{transaction_id := Asking, proposal := Ask} = Asked, I13} = ok(
        new_member_add_proposal, #{group_info => Open, identity => ~"carol"}, I12
    ),
    [proposal, transaction_id] = lists:sort(maps:keys(Asked)),
    {#{commit := Commit, welcome := Next}, I14} = ok(
        commit, #{state_id => Alice, by_reference => [Ask]}, I13
    ),
    {#{epoch_authenticator := Third}, I15} = ok(handle_pending_commit, #{state_id => Alice}, I14),
    {#{epoch_authenticator := Third}, I16} = ok(
        handle_commit, #{state_id => Bob, proposal => [Ask], commit => Commit}, I15
    ),
    {#{epoch_authenticator := Third}, I17} = ok(
        join_group,
        #{transaction_id => Asking, welcome => Next, encrypt_handshake => Encrypt},
        I16
    ),
    {#{group_info := Third3}, I18} = ok(group_info, #{state_id => Alice}, I17),
    {#{proposal := Remove}, I19} = ok(
        external_signer_proposal,
        #{
            signer_id => Signer,
            group_info => Third3,
            description => #{proposal_type => ~"remove", removed_id => ~"carol"}
        },
        I18
    ),
    {#{commit := Last}, I20} = ok(commit, #{state_id => Bob, by_reference => [Remove]}, I19),
    {#{epoch_authenticator := Fourth}, I21} = ok(handle_pending_commit, #{state_id => Bob}, I20),
    {#{epoch_authenticator := Fourth}, I22} = ok(
        handle_commit, #{state_id => Alice, proposal => [Remove], commit => Last}, I21
    ),
    {{error, unknown_id}, I22} = fuin_harness_mls:call(
        external_signer_proposal, #{signer_id => Alice, group_info => Third3}, I22
    ),
    {{error, unsupported}, I22} = fuin_harness_mls:call(
        external_signer_proposal,
        #{
            signer_id => Signer,
            group_info => Third3,
            description => #{proposal_type => ~"reinit"}
        },
        I22
    ),
    {{error, not_a_member}, I22} = fuin_harness_mls:call(
        external_signer_proposal,
        #{
            signer_id => Signer,
            group_info => Third3,
            description => #{proposal_type => ~"remove", removed_id => ~"nobody"}
        },
        I22
    ),
    {{error, malformed}, I22} = fuin_harness_mls:call(
        add_external_signer, #{state_id => Alice, external_sender => ~"no sender"}, I22
    ),
    {#{}, _} = ok(
        store_psk, #{state_or_transaction_id => Signer, psk_id => ~"id", psk_secret => ~"s"}, I22
    ).
