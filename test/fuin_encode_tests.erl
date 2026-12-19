-module(fuin_encode_tests).

-include_lib("eunit/include/eunit.hrl").

%% The decoder tests run every vector. A few here keep this module's own
%% tests complete, which is what mutation testing looks at.
vectors_test_() ->
    [
        ?_test(
            begin
                {ok, Term} = fuin_wire_cases:decode(Kind, Bytes),
                ?assertEqual(Bytes, fuin_wire_cases:encode(Kind, Term))
            end
        )
     || {_, Kind, Bytes} <- fuin_wire_cases:some(8)
    ].

psk_id_vector_test_() ->
    [
        ?_assertEqual(
            <<
                1,
                (fuin_codec:encode_vec(fuin_vectors:hex(P, ~"psk_id")))/binary,
                (fuin_codec:encode_vec(fuin_vectors:hex(P, ~"psk_nonce")))/binary
            >>,
            fuin_encode:psk_id(
                {external, fuin_vectors:hex(P, ~"psk_id"), fuin_vectors:hex(P, ~"psk_nonce")}
            )
        )
     || V <- fuin_vectors:load("psk_secret"),
        P <- fuin_vectors:list(V, ~"psks")
    ].

message_test_() ->
    Content = #{
        group_id => ~"id",
        epoch => 5,
        sender => {member, 7},
        authenticated_data => ~"a",
        content => {application, ~"hi"}
    },
    Auth = #{signature => ~"sig", confirmation_tag => undefined},
    Head = <<1:16, 1:16, 2, "id", 5:64>>,
    Commit = {commit, #{proposals => [], path => undefined}},
    Public = fun(C, A, Tag) ->
        fuin_encode:message({public_message, #{content => C, auth => A, membership_tag => Tag}})
    end,
    [
        ?_assertEqual(
            <<Head/binary, 1, 7:32, 1, "a", 1, 2, "hi", 3, "sig", 3, "tag">>,
            Public(Content, Auth, ~"tag")
        ),
        ?_assertEqual(
            <<Head/binary, 2, 9:32, 1, "a", 1, 2, "hi", 3, "sig">>,
            Public(Content#{sender := {external, 9}}, Auth, undefined)
        ),
        ?_assertEqual(
            <<Head/binary, 3, 1, "a", 2, 3:16, 6:32, 3, "sig">>,
            Public(
                Content#{sender := new_member_proposal, content := {proposal, {remove, 6}}},
                Auth,
                undefined
            )
        ),
        ?_assertEqual(
            <<Head/binary, 4, 1, "a", 3, 0, 0, 3, "sig", 1, "t">>,
            Public(
                Content#{sender := new_member_commit, content := Commit},
                Auth#{confirmation_tag := ~"t"},
                undefined
            )
        ),
        ?_assertError(function_clause, Public(Content, Auth, undefined)),
        ?_assertError(
            function_clause, Public(Content#{sender := {external, 9}}, Auth, ~"tag")
        ),
        ?_assertError(
            function_clause, Public(Content#{sender := new_member_proposal}, Auth, ~"tag")
        ),
        ?_assertError(
            function_clause, Public(Content#{sender := new_member_commit}, Auth, ~"tag")
        ),
        ?_assertError(function_clause, Public(Content#{content := Commit}, Auth, ~"tag")),
        ?_assertError(
            function_clause, Public(Content, Auth#{confirmation_tag := ~"t"}, ~"tag")
        ),
        ?_assertError(
            function_clause,
            Public(
                Content#{content := {proposal, {remove, 6}}},
                Auth#{confirmation_tag := ~"t"},
                ~"tag"
            )
        )
    ].

private_message_test_() ->
    [
        ?_assertEqual(
            <<1:16, 2:16, 2, "id", 5:64, Byte, 1, "a", 1, "s", 1, "c">>,
            fuin_encode:message(
                {private_message, #{
                    group_id => ~"id",
                    epoch => 5,
                    content_type => Type,
                    authenticated_data => ~"a",
                    encrypted_sender_data => ~"s",
                    ciphertext => ~"c"
                }}
            )
        )
     || {Byte, Type} <- [{1, application}, {2, proposal}, {3, commit}]
    ].

welcome_test() ->
    ?assertEqual(
        <<1:16, 3:16, 3:16, 11, 3, "ref", 3, "kem", 2, "ct", 4, "info">>,
        fuin_encode:message(
            {welcome, #{
                cipher_suite => 3,
                secrets => [#{new_member => ~"ref", encrypted_group_secrets => {~"kem", ~"ct"}}],
                encrypted_group_info => ~"info"
            }}
        )
    ).

group_info_test() ->
    Context = #{
        version => 1,
        cipher_suite => 2,
        group_id => ~"id",
        epoch => 3,
        tree_hash => ~"tree",
        confirmed_transcript_hash => ~"hash",
        extensions => [{4, ~"x"}]
    },
    Encoded = <<1:16, 2:16, 2, "id", 3:64, 4, "tree", 4, "hash", 4, 4:16, 1, "x">>,
    ?assertEqual(Encoded, fuin_encode:group_context(Context)),
    GroupInfo = #{
        group_context => Context,
        extensions => [{5, ~"y"}, {6, <<>>}],
        confirmation_tag => ~"tag",
        signer => 8,
        signature => ~"sig"
    },
    Rest = <<7, 5:16, 1, "y", 6:16, 0, 3, "tag", 8:32, 3, "sig">>,
    ?assertEqual(<<Encoded/binary, Rest/binary>>, fuin_encode:group_info(GroupInfo)),
    ?assertEqual(
        <<Encoded/binary, 7, 5:16, 1, "y", 6:16, 0, 3, "tag", 8:32>>,
        fuin_encode:group_info_tbs(GroupInfo)
    ),
    ?assertEqual(
        <<1:16, 4:16, Encoded/binary, Rest/binary>>,
        fuin_encode:message({group_info, GroupInfo})
    ).

leaf() ->
    #{
        encryption_key => ~"enc",
        signature_key => ~"sig",
        credential => {basic, ~"me"},
        capabilities => #{
            versions => [1],
            cipher_suites => [1, 2],
            extensions => [3],
            proposals => [4, 5],
            credentials => [6]
        },
        source => {key_package, 10, 20},
        extensions => [],
        signature => ~"ok"
    }.

leaf_node_test_() ->
    Head = <<3, "enc", 3, "sig">>,
    Capabilities = <<2, 1:16, 4, 1:16, 2:16, 2, 3:16, 4, 4:16, 5:16, 2, 6:16>>,
    [
        ?_assertEqual(
            <<Head/binary, 1:16, 2, "me", Capabilities/binary, 1, 10:64, 20:64, 0, 2, "ok">>,
            fuin_encode:leaf_node(leaf())
        ),
        ?_assertEqual(
            <<Head/binary, 2:16, 5, 1, "a", 2, "bc", Capabilities/binary, 2, 0, 2, "ok">>,
            fuin_encode:leaf_node((leaf())#{credential := {x509, [~"a", ~"bc"]}, source := update})
        ),
        ?_assertEqual(
            <<Head/binary, 1:16, 2, "me", Capabilities/binary, 3, 4, "hash", 0, 2, "ok">>,
            fuin_encode:leaf_node((leaf())#{source := {commit, ~"hash"}})
        )
    ].

key_package_test() ->
    Leaf = fuin_encode:leaf_node(leaf()),
    KeyPackage = #{
        version => 1,
        cipher_suite => 7,
        init_key => ~"init",
        leaf_node => leaf(),
        extensions => [{2, <<>>}],
        signature => ~"sig"
    },
    Encoded = <<1:16, 7:16, 4, "init", Leaf/binary, 3, 2:16, 0, 3, "sig">>,
    ?assertEqual(Encoded, fuin_encode:key_package(KeyPackage)),
    ?assertEqual(
        <<1:16, 7:16, 4, "init", Leaf/binary, 3, 2:16, 0>>,
        fuin_encode:key_package_tbs(KeyPackage)
    ),
    ?assertEqual(<<1:16, 5:16, Encoded/binary>>, fuin_encode:message({key_package, KeyPackage})),
    ?assertEqual(<<1:16, Encoded/binary>>, fuin_encode:proposal({add, KeyPackage})).

%% The list of the external_senders extension, section 12.1.8.1.
external_senders_test_() ->
    Basic = #{signature_key => ~"key", credential => {basic, ~"ds"}},
    Certified = #{signature_key => <<>>, credential => {x509, [~"c"]}},
    [
        ?_assertEqual(<<3, "key", 1:16, 2, "ds">>, fuin_encode:external_sender(Basic)),
        ?_assertEqual(<<0, 2:16, 2, 1, "c">>, fuin_encode:external_sender(Certified)),
        ?_assertEqual(<<0>>, fuin_encode:external_senders([])),
        ?_assertEqual(
            <<15, 3, "key", 1:16, 2, "ds", 0, 2:16, 2, 1, "c">>,
            fuin_encode:external_senders([Basic, Certified])
        )
    ].

proposal_test_() ->
    Leaf = fuin_encode:leaf_node(leaf()),
    [
        ?_assertEqual(Bin, fuin_encode:proposal(Proposal))
     || {Proposal, Bin} <- [
            {{update, leaf()}, <<2:16, Leaf/binary>>},
            {{remove, 9}, <<3:16, 9:32>>},
            {{psk, {external, ~"id", ~"n"}}, <<4:16, 1, 2, "id", 1, "n">>},
            {
                {reinit, #{
                    group_id => ~"id", version => 1, cipher_suite => 3, extensions => [{9, ~"x"}]
                }},
                <<5:16, 2, "id", 1:16, 3:16, 4, 9:16, 1, "x">>
            },
            {{external_init, ~"kem"}, <<6:16, 3, "kem">>},
            {{group_context_extensions, [{9, ~"ab"}]}, <<7:16, 5, 9:16, 2, "ab">>}
        ]
    ].

psk_id_test_() ->
    [
        ?_assertEqual(Bin, fuin_encode:psk_id(Id))
     || {Id, Bin} <- [
            {{external, ~"id", ~"n"}, <<1, 2, "id", 1, "n">>},
            {{resumption, application, ~"g", 7, ~"n"}, <<2, 1, 1, "g", 7:64, 1, "n">>},
            {{resumption, reinit, ~"g", 7, ~"n"}, <<2, 2, 1, "g", 7:64, 1, "n">>},
            {{resumption, branch, ~"g", 7, ~"n"}, <<2, 3, 1, "g", 7:64, 1, "n">>}
        ]
    ].

commit_test_() ->
    Leaf = fuin_encode:leaf_node(leaf()),
    [
        ?_assertEqual(
            <<12, 1, 3:16, 1:32, 2, 3, "ref", 0>>,
            fuin_encode:commit(#{
                proposals => [{proposal, {remove, 1}}, {reference, ~"ref"}], path => undefined
            })
        ),
        ?_assertEqual(
            <<0, 1, Leaf/binary, 10, 1, "k", 4, 1, "e", 1, "c", 1, "l", 0>>,
            fuin_encode:commit(#{
                proposals => [],
                path => #{
                    leaf_node => leaf(),
                    nodes => [
                        #{encryption_key => ~"k", encrypted_path_secret => [{~"e", ~"c"}]},
                        #{encryption_key => ~"l", encrypted_path_secret => []}
                    ]
                }
            })
        )
    ].

group_secrets_test_() ->
    [
        ?_assertEqual(
            <<4, "join", 0, 0>>,
            fuin_encode:group_secrets(#{
                joiner_secret => ~"join", path_secret => undefined, psks => []
            })
        ),
        ?_assertEqual(
            <<4, "join", 1, 4, "path", 6, 1, 2, "id", 1, "n">>,
            fuin_encode:group_secrets(#{
                joiner_secret => ~"join",
                path_secret => ~"path",
                psks => [{external, ~"id", ~"n"}]
            })
        )
    ].

no_secret_in_trace_test_() ->
    Secret = ~"SECRETSECRETSECRETSECRETSECRETSE",
    [
        ?_test(
            begin
                {Reason, Trace} = fuin_vectors:trace(fuin_encode, group_secrets, [Term]),
                ?assertEqual(badarg, Reason),
                ?assertEqual(nomatch, binary:match(Trace, Secret))
            end
        )
     || Term <- [
            Secret,
            #{joiner_secret => Secret},
            #{joiner_secret => Secret, path_secret => undefined, psks => not_a_list},
            #{joiner_secret => Secret, path_secret => not_a_secret, psks => []},
            #{joiner_secret => not_a_secret, path_secret => Secret, psks => []},
            #{joiner_secret => Secret, path_secret => undefined, psks => [bad]},
            #{
                joiner_secret => Secret,
                path_secret => undefined,
                psks => [{resumption, application, <<>>, 1 bsl 64, <<>>}]
            }
        ]
    ].

ratchet_tree_test_() ->
    Leaf = fuin_encode:leaf_node(leaf()),
    Parent = <<1, "k", 1, "h", 8, 1:32, 3:32>>,
    Nodes = <<1, 1, Leaf/binary, 0, 1, 2, Parent/binary>>,
    [
        ?_assertEqual(
            <<1:2, (byte_size(Nodes)):14, Nodes/binary>>,
            fuin_encode:ratchet_tree([
                {leaf, leaf()},
                undefined,
                {parent, #{
                    encryption_key => ~"k", parent_hash => ~"h", unmerged_leaves => [1, 3]
                }}
            ])
        ),
        ?_assertEqual(<<0>>, fuin_encode:ratchet_tree([])),
        ?_assertEqual(<<2, 0, 0>>, fuin_encode:ratchet_tree([undefined, undefined]))
    ].

%% A number that does not fit its field must fail, not wrap.
range_test_() ->
    Resumption = fun(Epoch) -> {resumption, application, <<>>, Epoch, <<>>} end,
    [
        ?_assertEqual(<<3:16, 0:32>>, fuin_encode:proposal({remove, 0})),
        ?_assertEqual(<<3:16, 16#FFFFFFFF:32>>, fuin_encode:proposal({remove, 16#FFFFFFFF})),
        ?_assertEqual(
            <<7:16, 3, 16#FFFF:16, 0>>,
            fuin_encode:proposal({group_context_extensions, [{16#FFFF, <<>>}]})
        ),
        ?_assertEqual(
            <<7:16, 3, 0:16, 0>>, fuin_encode:proposal({group_context_extensions, [{0, <<>>}]})
        ),
        ?_assertEqual(
            <<2, 1, 0, 16#FFFFFFFFFFFFFFFF:64, 0>>,
            fuin_encode:psk_id(Resumption(16#FFFFFFFFFFFFFFFF))
        ),
        ?_assertEqual(<<2, 1, 0, 0:64, 0>>, fuin_encode:psk_id(Resumption(0)))
    ] ++
        [
            ?_assertError(function_clause, apply(fuin_encode, Function, [Term]))
         || {Function, Term} <- [
                {proposal, {remove, 1 bsl 32}},
                {proposal, {remove, -1}},
                {proposal, {remove, 1.0}},
                {proposal, {group_context_extensions, [{1 bsl 16, <<>>}]}},
                {proposal, {group_context_extensions, [{-1, <<>>}]}},
                {psk_id, Resumption(1 bsl 64)},
                {psk_id, Resumption(-1)}
            ]
        ].

strict_list_test() ->
    ?assertError(
        {badmatch, not_an_extension},
        apply(fuin_encode, proposal, [{group_context_extensions, [{1, <<>>}, not_an_extension]}])
    ).

context() ->
    #{
        version => 1,
        cipher_suite => 2,
        group_id => ~"id",
        epoch => 3,
        tree_hash => ~"tree",
        confirmed_transcript_hash => ~"hash",
        extensions => []
    }.

framed(Sender, Body) ->
    #{
        group_id => ~"id",
        epoch => 5,
        sender => Sender,
        authenticated_data => ~"a",
        content => Body
    }.

framed_bytes(Sender, Body) ->
    <<2, "id", 5:64, Sender/binary, 1, "a", Body/binary>>.

content_tbs_test_() ->
    Context = fuin_encode:group_context(context()),
    Remove = {proposal, {remove, 6}},
    Commit = {commit, #{proposals => [], path => undefined}},
    [
        ?_assertEqual(
            <<1:16, Number:16, (framed_bytes(SenderBytes, BodyBytes))/binary, Signed/binary>>,
            fuin_encode:content_tbs(Wire, framed(Sender, Body), context())
        )
     || {Wire, Number, Sender, SenderBytes, Body, BodyBytes, Signed} <- [
            {public_message, 1, {member, 7}, <<1, 7:32>>, Remove, <<2, 3:16, 6:32>>, Context},
            {private_message, 2, {member, 7}, <<1, 7:32>>, Remove, <<2, 3:16, 6:32>>, Context},
            {private_message, 2, {member, 7}, <<1, 7:32>>, {application, ~"hi"}, <<1, 2, "hi">>,
                Context},
            {public_message, 1, new_member_commit, <<4>>, Commit, <<3, 0, 0>>, Context},
            {public_message, 1, {external, 2}, <<2, 2:32>>, Remove, <<2, 3:16, 6:32>>, <<>>},
            {public_message, 1, new_member_proposal, <<3>>, Remove, <<2, 3:16, 6:32>>, <<>>}
        ]
    ].

content_tbm_test_() ->
    Commit = framed({member, 7}, {commit, #{proposals => [], path => undefined}}),
    Remove = framed({member, 7}, {proposal, {remove, 6}}),
    [
        ?_assertEqual(
            <<(fuin_encode:content_tbs(public_message, Remove, context()))/binary, 3, "sig">>,
            fuin_encode:content_tbm(
                Remove, #{signature => ~"sig", confirmation_tag => undefined}, context()
            )
        ),
        ?_assertEqual(
            <<
                (fuin_encode:content_tbs(public_message, Commit, context()))/binary,
                3,
                "sig",
                3,
                "tag"
            >>,
            fuin_encode:content_tbm(
                Commit, #{signature => ~"sig", confirmation_tag => ~"tag"}, context()
            )
        )
    ].

authenticated_content_test_() ->
    Commit = {commit, #{proposals => [], path => undefined}},
    Content = framed({member, 7}, Commit),
    Framed = framed_bytes(<<1, 7:32>>, <<3, 0, 0>>),
    Signed = #{
        wire_format => public_message,
        content => Content,
        auth => #{signature => ~"sig", confirmation_tag => ~"tag"}
    },
    Proposal = Signed#{
        content := framed({member, 7}, {proposal, {remove, 6}}),
        auth := #{signature => ~"sig", confirmation_tag => undefined}
    },
    [
        ?_assertEqual(
            <<1:16, Framed/binary, 3, "sig", 3, "tag">>, fuin_encode:authenticated_content(Signed)
        ),
        ?_assertEqual(
            <<2:16, Framed/binary, 3, "sig", 3, "tag">>,
            fuin_encode:authenticated_content(Signed#{wire_format := private_message})
        ),
        ?_assertEqual(<<1:16, Framed/binary, 3, "sig">>, fuin_encode:transcript_input(Signed)),
        ?_assertEqual(
            <<2:16, Framed/binary, 3, "sig">>,
            fuin_encode:transcript_input(Signed#{wire_format := private_message})
        ),
        ?_assertEqual(
            <<1:16, 2, "id", 5:64, 1, 7:32, 1, "a", 2, 3:16, 6:32, 3, "sig">>,
            fuin_encode:authenticated_content(Proposal)
        )
    ].

%% These may be handed plaintext.
content_trace_test_() ->
    Content = framed({member, 7}, {application, ~"SECRET"}),
    Auth = #{signature => ~"sig", confirmation_tag => undefined},
    Signed = #{wire_format => private_message, content => Content, auth => Auth},
    [
        ?_assertEqual(badarg, fuin_vectors:bare(fuin_encode, Function, Args))
     || {Function, Args} <- [
            {content_tbs, [private_message, maps:remove(epoch, Content), context()]},
            {content_tbs, [private_message, maps:remove(sender, Content), context()]},
            {content_tbs, [other_wire, Content, context()]},
            {content_tbs, [private_message, Content, #{}]},
            {content_tbm, [maps:remove(content, Content), Auth, context()]},
            {content_tbm, [maps:remove(epoch, Content), Auth, context()]},
            {content_tbm, [Content, #{}, context()]},
            {content_tbm, [Content, Auth#{confirmation_tag := ~"tag"}, context()]},
            {authenticated_content, [maps:remove(auth, Signed)]},
            {authenticated_content, [Signed#{content := maps:remove(epoch, Content)}]},
            {authenticated_content, [Signed#{wire_format := other_wire}]},
            {transcript_input, [Signed]},
            {transcript_input, [maps:remove(content, Signed)]}
        ]
    ].

aad_test_() ->
    [
        ?_assertEqual(
            <<2, "id", 5:64, Byte, 1, "a">>, fuin_encode:content_aad(~"id", 5, Type, ~"a")
        )
     || {Byte, Type} <- [{1, application}, {2, proposal}, {3, commit}]
    ] ++
        [
            ?_assertEqual(<<2, "id", 5:64, Byte>>, fuin_encode:sender_data_aad(~"id", 5, Type))
         || {Byte, Type} <- [{1, application}, {2, proposal}, {3, commit}]
        ].

sender_data_test_() ->
    [
        ?_assertEqual(
            <<7:32, 9:32, "abcd">>,
            fuin_encode:sender_data(#{leaf => 7, generation => 9, reuse_guard => ~"abcd"})
        ),
        ?_assertError(
            function_clause,
            apply(fuin_encode, sender_data, [
                #{leaf => 7, generation => 9, reuse_guard => ~"abc"}
            ])
        ),
        ?_assertError(
            function_clause,
            apply(fuin_encode, sender_data, [
                #{leaf => 7, generation => 1 bsl 32, reuse_guard => ~"abcd"}
            ])
        )
    ].

private_content_test_() ->
    Auth = #{signature => ~"sig", confirmation_tag => undefined},
    Commit = {commit, #{proposals => [], path => undefined}},
    [
        ?_assertEqual(
            <<2, "hi", 3, "sig">>, fuin_encode:private_content({application, ~"hi"}, Auth, 0)
        ),
        ?_assertEqual(
            <<2, "hi", 3, "sig", 0, 0, 0>>,
            fuin_encode:private_content({application, ~"hi"}, Auth, 3)
        ),
        ?_assertEqual(
            <<3:16, 6:32, 3, "sig", 0>>,
            fuin_encode:private_content({proposal, {remove, 6}}, Auth, 1)
        ),
        ?_assertEqual(
            <<0, 0, 3, "sig", 3, "tag">>,
            fuin_encode:private_content(Commit, Auth#{confirmation_tag := ~"tag"}, 0)
        )
    ] ++
        [
            ?_assertEqual(badarg, fuin_vectors:bare(fuin_encode, private_content, Args))
         || Args <- [
                [{application, ~"SECRET"}, Auth, -1],
                [{application, ~"SECRET"}, Auth, many],
                [{application, ~"SECRET"}, #{}, 0],
                [{application, not_data}, Auth, 0],
                [{application, ~"SECRET"}, Auth#{confirmation_tag := ~"tag"}, 0],
                [Commit, Auth, 0],
                [~"SECRET", Auth, 0]
            ]
        ].

tree_leaf(Source) ->
    #{
        encryption_key => ~"enc",
        signature_key => ~"sig",
        credential => {basic, ~"id"},
        capabilities => #{
            versions => [1],
            cipher_suites => [2],
            extensions => [3],
            proposals => [4],
            credentials => [1]
        },
        source => Source,
        extensions => [{5, ~"e"}],
        signature => ~"signed"
    }.

leaf_node_tbs_test_() ->
    Head = <<3, "enc", 3, "sig", 1:16, 2, "id", 2, 1:16, 2, 2:16, 2, 3:16, 2, 4:16, 2, 1:16>>,
    Tail = <<4, 5:16, 1, "e">>,
    [
        ?_assertEqual(
            <<Head/binary, 2, Tail/binary, 5, "group", 7:32>>,
            fuin_encode:leaf_node_tbs(tree_leaf(update), {~"group", 7})
        ),
        ?_assertEqual(
            <<Head/binary, 3, 2, "ph", Tail/binary, 5, "group", 7:32>>,
            fuin_encode:leaf_node_tbs(tree_leaf({commit, ~"ph"}), {~"group", 7})
        ),
        ?_assertEqual(
            <<Head/binary, 1, 8:64, 9:64, Tail/binary>>,
            fuin_encode:leaf_node_tbs(tree_leaf({key_package, 8, 9}), {~"group", 7})
        ),
        ?_assertEqual(
            <<Head/binary, 1, 8:64, 9:64, Tail/binary>>,
            fuin_encode:leaf_node_tbs(tree_leaf({key_package, 8, 9}), none)
        ),
        ?_assertEqual(
            <<Head/binary, 2, Tail/binary, 6, "signed">>, fuin_encode:leaf_node(tree_leaf(update))
        ),
        ?_assertError(function_clause, fuin_encode:leaf_node_tbs(tree_leaf(update), none)),
        ?_assertError(
            function_clause, fuin_encode:leaf_node_tbs(tree_leaf(update), {~"group", 1 bsl 32})
        )
    ].

tree_hash_input_test_() ->
    Leaf = fuin_encode:leaf_node(tree_leaf(update)),
    Parent = #{encryption_key => ~"key", parent_hash => ~"ph", unmerged_leaves => [1, 4]},
    [
        ?_assertEqual(<<1, 6:32, 0>>, fuin_encode:leaf_hash_input(6, undefined)),
        ?_assertEqual(
            <<1, 6:32, 1, Leaf/binary>>, fuin_encode:leaf_hash_input(6, tree_leaf(update))
        ),
        ?_assertError(function_clause, fuin_encode:leaf_hash_input(1 bsl 32, undefined)),
        ?_assertError(function_clause, fuin_encode:leaf_hash_input(-1, tree_leaf(update))),
        ?_assertEqual(
            <<2, 0, 1, "l", 2, "rr">>, fuin_encode:node_hash_input(undefined, ~"l", ~"rr")
        ),
        ?_assertEqual(
            <<2, 1, 3, "key", 2, "ph", 8, 1:32, 4:32, 1, "l", 2, "rr">>,
            fuin_encode:node_hash_input(Parent, ~"l", ~"rr")
        ),
        ?_assertEqual(
            <<3, "key", 2, "ph", 4, "hash">>,
            fuin_encode:parent_hash_input(~"key", ~"ph", ~"hash")
        ),
        ?_assertEqual(<<1, "k", 0, 0>>, fuin_encode:parent_hash_input(~"k", <<>>, <<>>))
    ].

required_capabilities_test_() ->
    [
        ?_assertEqual(
            <<4, 3:16, 16#F001:16, 2, 9:16, 0>>,
            fuin_encode:required_capabilities(#{
                extensions => [3, 16#F001], proposals => [9], credentials => []
            })
        ),
        ?_assertEqual(
            <<0, 0, 2, 1:16>>,
            fuin_encode:required_capabilities(#{
                extensions => [], proposals => [], credentials => [1]
            })
        )
    ].
