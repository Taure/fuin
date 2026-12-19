-module(fuin_decode_tests).

-include_lib("eunit/include/eunit.hrl").

vectors_test_() ->
    {timeout, 60, fun() ->
        [
            begin
                {ok, Term} = fuin_wire_cases:decode(Kind, Bytes),
                ?assertEqual({Field, Bytes}, {Field, fuin_wire_cases:encode(Kind, Term)})
            end
         || {Field, Kind, Bytes} <- fuin_wire_cases:all()
        ]
    end}.

shape_test_() ->
    [
        ?_assertEqual(Shape, shape(Field))
     || {Field, Shape} <- [
            {~"mls_welcome", welcome},
            {~"mls_group_info", group_info},
            {~"mls_key_package", key_package},
            {~"add_proposal", add},
            {~"update_proposal", update},
            {~"remove_proposal", remove},
            {~"pre_shared_key_proposal", psk},
            {~"re_init_proposal", reinit},
            {~"external_init_proposal", external_init},
            {~"group_context_extensions_proposal", group_context_extensions},
            {~"public_message_application", {public_message, application}},
            {~"public_message_proposal", {public_message, proposal}},
            {~"public_message_commit", {public_message, commit}},
            {~"private_message", private_message}
        ]
    ].

shape(Field) ->
    [{Kind, Bytes} | _] = [{K, B} || {F, K, B} <- fuin_wire_cases:some(1), F =:= Field],
    case fuin_wire_cases:decode(Kind, Bytes) of
        {ok, {public_message, #{content := #{content := {Type, _}}}}} ->
            {public_message, Type};
        {ok, {Tag, _}} ->
            Tag
    end.

rest_test_() ->
    [
        ?_assertEqual(
            {Field, {error, malformed}},
            {Field, fuin_wire_cases:decode(Kind, <<Bytes/binary, 0>>)}
        )
     || {Field, Kind, Bytes} <- fuin_wire_cases:some(1)
    ].

%% Cut short anywhere, a struct is malformed and nothing raises.
truncated_test_() ->
    {timeout, 120, fun() ->
        [
            ?assertEqual(
                {Field, Size, {error, malformed}},
                {Field, Size, fuin_wire_cases:decode(Kind, binary:part(Bytes, 0, Size))}
            )
         || {Field, Kind, Bytes} <- fuin_wire_cases:some(4),
            Size <- lists:seq(0, byte_size(Bytes) - 1)
        ]
    end}.

%% Whatever is accepted has one encoding: writing it gives back the bytes
%% that were read. Nothing raises.
damaged_test_() ->
    {timeout, 120, fun() ->
        _ = rand:seed(exsss, {1, 2, 3}),
        [
            damaged(Kind, Bytes, Position, Byte)
         || {_, Kind, Bytes} <- fuin_wire_cases:some(4),
            Position <- lists:seq(0, byte_size(Bytes) - 1),
            Byte <- [0, 1, 2, 16#40, 16#FF, rand:uniform(256) - 1]
        ]
    end}.

damaged(Kind, Bytes, Position, Byte) ->
    <<Before:Position/binary, _, After/binary>> = Bytes,
    Damaged = <<Before/binary, Byte, After/binary>>,
    case fuin_wire_cases:decode(Kind, Damaged) of
        {ok, Term} -> ?assertEqual(Damaged, fuin_wire_cases:encode(Kind, Term));
        {error, malformed} -> ok
    end.

message_test_() ->
    [
        ?_assertEqual({error, malformed}, fuin_decode:message(Bin))
     || Bin <- [
            <<>>,
            <<1:16>>,
            <<0:16, 5:16>>,
            <<2:16, 5:16>>,
            <<1:16, 0:16>>,
            <<1:16, 6:16>>,
            <<1:16, 3:16>>,
            <<1:16, 3:16, 0>>
        ]
    ].

sender_test_() ->
    [
        ?_assertEqual(Result, sender(Sender))
     || {Sender, Result} <- [
            {<<1, 7:32>>, {member, 7}},
            {<<2, 9:32>>, {external, 9}},
            {<<3>>, new_member_proposal},
            {<<4>>, new_member_commit},
            {<<0>>, malformed},
            {<<5>>, malformed},
            {<<1, 7:24>>, malformed}
        ]
    ].

sender(Sender) ->
    Tag =
        case Sender of
            <<1, _/binary>> -> <<3, "tag">>;
            _ -> <<>>
        end,
    Bin = <<1:16, 1:16, 2, "id", 5:64, Sender/binary, 0, 1, 0, 3, "sig", Tag/binary>>,
    case fuin_decode:message(Bin) of
        {ok, {public_message, #{content := #{sender := Result, epoch := 5}}}} -> Result;
        {error, malformed} -> malformed
    end.

content_test_() ->
    Head = <<1:16, 1:16, 0, 0:64, 3, 0>>,
    Path = <<0>>,
    [
        ?_assertMatch(
            {ok,
                {public_message, #{
                    content := #{content := {application, ~"hi"}},
                    auth := #{signature := ~"sig", confirmation_tag := undefined},
                    membership_tag := undefined
                }}},
            fuin_decode:message(<<Head/binary, 1, 2, "hi", 3, "sig">>)
        ),
        ?_assertMatch(
            {ok,
                {public_message, #{
                    content := #{content := {proposal, {remove, 6}}},
                    auth := #{signature := ~"sig", confirmation_tag := undefined}
                }}},
            fuin_decode:message(<<Head/binary, 2, 3:16, 6:32, 3, "sig">>)
        ),
        ?_assertMatch(
            {ok,
                {public_message, #{
                    content := #{content := {commit, #{proposals := [], path := undefined}}},
                    auth := #{signature := ~"sig", confirmation_tag := ~"tag"}
                }}},
            fuin_decode:message(<<Head/binary, 3, 0, Path/binary, 3, "sig", 3, "tag">>)
        ),
        ?_assertEqual({error, malformed}, fuin_decode:message(<<Head/binary, 0, 0, 3, "sig">>)),
        ?_assertEqual({error, malformed}, fuin_decode:message(<<Head/binary, 4, 0, 3, "sig">>))
    ].

private_message_test_() ->
    Tail = <<1, "a", 1, "s", 1, "c">>,
    [
        ?_assertEqual(
            {ok,
                {private_message, #{
                    group_id => ~"id",
                    epoch => 5,
                    content_type => Type,
                    authenticated_data => ~"a",
                    encrypted_sender_data => ~"s",
                    ciphertext => ~"c"
                }}},
            fuin_decode:message(<<1:16, 2:16, 2, "id", 5:64, Byte, Tail/binary>>)
        )
     || {Byte, Type} <- [{1, application}, {2, proposal}, {3, commit}]
    ] ++
        [
            ?_assertEqual(
                {error, malformed},
                fuin_decode:message(<<1:16, 2:16, 2, "id", 5:64, Byte, Tail/binary>>)
            )
         || Byte <- [0, 4, 255]
        ].

%% The list of the external_senders extension, section 12.1.8.1.
external_senders_test_() ->
    Basic = #{signature_key => ~"key", credential => {basic, ~"ds"}},
    Certified = #{signature_key => <<>>, credential => {x509, [~"c"]}},
    One = <<3, "key", 1:16, 2, "ds">>,
    Both = <<15, One/binary, 0, 2:16, 2, 1, "c">>,
    [
        ?_assertEqual({ok, Basic}, fuin_decode:external_sender(One)),
        ?_assertEqual({ok, Certified}, fuin_decode:external_sender(<<0, 2:16, 2, 1, "c">>)),
        ?_assertEqual({ok, []}, fuin_decode:external_senders(<<0>>)),
        ?_assertEqual({ok, [Basic, Certified]}, fuin_decode:external_senders(Both))
    ] ++
        [
            ?_assertEqual({error, malformed}, fuin_decode:external_sender(Bin))
         || Bin <- [
                <<>>,
                <<One/binary, 0>>,
                binary:part(One, 0, byte_size(One) - 1),
                <<3, "key">>,
                <<3, "key", 9:16, 2, "ds">>
            ]
        ] ++
        [
            ?_assertEqual({error, malformed}, fuin_decode:external_senders(Bin))
         || Bin <- [
                <<>>,
                <<1, 0>>,
                <<Both/binary, 0>>,
                binary:part(Both, 0, byte_size(Both) - 1),
                <<9, 3, "key", 9:16, 2, "ds">>
            ]
        ].

proposal_test_() ->
    [
        ?_assertEqual(Result, fuin_decode:proposal(Bin))
     || {Bin, Result} <- [
            {<<3:16, 9:32>>, {ok, {remove, 9}}},
            {<<3:16, 9:32, "rest">>, {error, malformed}},
            {<<3:16, 9:24>>, {error, malformed}},
            {<<6:16, 3, "kem">>, {ok, {external_init, ~"kem"}}},
            {<<7:16, 0>>, {ok, {group_context_extensions, []}}},
            {<<7:16, 5, 9:16, 2, "ab">>, {ok, {group_context_extensions, [{9, ~"ab"}]}}},
            {
                <<7:16, 8, 9:16, 2, "ab", 8:16, 0>>,
                {ok, {group_context_extensions, [{9, ~"ab"}, {8, <<>>}]}}
            },
            {<<7:16, 8, 9:16, 2, "ab", 9:16, 0>>, {error, malformed}},
            {<<7:16, 9, 9:16, 0, 8:16, 0, 9:16, 0>>, {error, malformed}},
            {<<7:16, 4, 9:16, 2, "ab">>, {error, malformed}},
            {<<7:16, 1, 9>>, {error, malformed}},
            {
                <<5:16, 2, "id", 1:16, 3:16, 0>>,
                {ok,
                    {reinit, #{
                        group_id => ~"id", version => 1, cipher_suite => 3, extensions => []
                    }}}
            },
            {<<5:16, 2, "id", 1:16, 3>>, {error, malformed}},
            {<<0:16, 0>>, {error, malformed}},
            {<<8:16, 0>>, {error, malformed}},
            {<<16#F000:16, 0>>, {error, malformed}},
            {<<3>>, {error, malformed}},
            {<<>>, {error, malformed}}
        ]
    ].

psk_id_test_() ->
    [
        ?_assertEqual(Result, fuin_decode:psk_id(Bin))
     || {Bin, Result} <- [
            {<<1, 2, "id", 1, "n">>, {ok, {external, ~"id", ~"n"}}},
            {<<2, 1, 1, "g", 7:64, 1, "n">>, {ok, {resumption, application, ~"g", 7, ~"n"}}},
            {<<2, 2, 1, "g", 7:64, 1, "n">>, {ok, {resumption, reinit, ~"g", 7, ~"n"}}},
            {<<2, 3, 1, "g", 7:64, 1, "n">>, {ok, {resumption, branch, ~"g", 7, ~"n"}}},
            {<<2, 0, 1, "g", 7:64, 1, "n">>, {error, malformed}},
            {<<2, 4, 1, "g", 7:64, 1, "n">>, {error, malformed}},
            {<<2, 1, 1, "g", 7:56, 0>>, {error, malformed}},
            {<<0, 2, "id", 1, "n">>, {error, malformed}},
            {<<3, 2, "id", 1, "n">>, {error, malformed}},
            {<<>>, {error, malformed}}
        ]
    ].

group_context_test_() ->
    [
        ?_assertEqual(
            {ok, #{
                version => 1,
                cipher_suite => 2,
                group_id => ~"id",
                epoch => 3,
                tree_hash => ~"tree",
                confirmed_transcript_hash => ~"hash",
                extensions => [{4, ~"x"}]
            }},
            fuin_decode:group_context(
                <<1:16, 2:16, 2, "id", 3:64, 4, "tree", 4, "hash", 4, 4:16, 1, "x">>
            )
        ),
        ?_assertEqual(
            {error, malformed},
            fuin_decode:group_context(
                <<1:16, 2:16, 2, "id", 3:64, 4, "tree", 4, "hash", 4, 4:16, 1, "x", "rest">>
            )
        ),
        ?_assertEqual(
            {error, malformed},
            fuin_decode:group_context(
                <<2:16, 2:16, 2, "id", 3:64, 4, "tree", 4, "hash", 4, 4:16, 1, "x">>
            )
        ),
        ?_assertEqual({error, malformed}, fuin_decode:group_context(<<1:16, 2>>)),
        ?_assertEqual({error, malformed}, fuin_decode:group_context(<<1:16, 2:16, 2, "id", 3:56>>))
    ].

group_info_test() ->
    Context = <<1:16, 2:16, 0, 3:64, 0, 0, 0>>,
    ?assertMatch(
        {ok, #{
            group_context := #{epoch := 3},
            extensions := [{4, ~"x"}],
            confirmation_tag := ~"tag",
            signer := 8,
            signature := ~"sig"
        }},
        fuin_decode:group_info(<<Context/binary, 4, 4:16, 1, "x", 3, "tag", 8:32, 3, "sig">>)
    ),
    ?assertEqual(
        {error, malformed},
        fuin_decode:group_info(<<Context/binary, 4, 4:16, 1, "x", 3, "tag", 8:24>>)
    ).

leaf_node_test_() ->
    Head = <<3, "enc", 3, "sig">>,
    Capabilities = <<2, 1:16, 4, 1:16, 2:16, 0, 0, 2, 1:16>>,
    Tail = <<0, 2, "ok">>,
    Leaf = fun(Credential, Source) ->
        fuin_decode:leaf_node(
            <<Head/binary, Credential/binary, Capabilities/binary, Source/binary, Tail/binary>>
        )
    end,
    [
        ?_assertEqual(
            {ok, #{
                encryption_key => ~"enc",
                signature_key => ~"sig",
                credential => {basic, ~"me"},
                capabilities => #{
                    versions => [1],
                    cipher_suites => [1, 2],
                    extensions => [],
                    proposals => [],
                    credentials => [1]
                },
                source => {key_package, 10, 20},
                extensions => [],
                signature => ~"ok"
            }},
            Leaf(<<1:16, 2, "me">>, <<1, 10:64, 20:64>>)
        ),
        ?_assertMatch(
            {ok, #{credential := {x509, [~"a", ~"bc"]}, source := update}},
            Leaf(<<2:16, 5, 1, "a", 2, "bc">>, <<2>>)
        ),
        ?_assertMatch(
            {ok, #{credential := {x509, []}, source := {commit, ~"hash"}}},
            Leaf(<<2:16, 0>>, <<3, 4, "hash">>)
        ),
        ?_assertEqual({error, malformed}, Leaf(<<0:16, 2, "me">>, <<2>>)),
        ?_assertEqual({error, malformed}, Leaf(<<3:16, 2, "me">>, <<2>>)),
        ?_assertEqual({error, malformed}, Leaf(<<2:16, 2, 3, "a">>, <<2>>)),
        ?_assertEqual({error, malformed}, Leaf(<<1:16, 2, "me">>, <<0>>)),
        ?_assertEqual({error, malformed}, Leaf(<<1:16, 2, "me">>, <<4>>)),
        ?_assertEqual({error, malformed}, Leaf(<<1:16, 2, "me">>, <<1, 10:64, 20:56>>))
    ].

odd_list_test_() ->
    Leaf = fun(Capabilities) ->
        fuin_decode:leaf_node(<<0, 0, 1:16, 0, Capabilities/binary, 2, 0, 0>>)
    end,
    [
        ?_assertMatch(
            {ok, #{capabilities := #{versions := [1, 2]}}},
            Leaf(<<4, 1:16, 2:16, 0, 0, 0, 0>>)
        ),
        ?_assertEqual({error, malformed}, Leaf(<<3, 1:16, 2, 0, 0, 0, 0>>)),
        ?_assertEqual({error, malformed}, Leaf(<<1, 1, 0, 0, 0, 0>>)),
        ?_assertEqual({error, malformed}, Leaf(<<0, 0, 0, 0, 1, 1>>))
    ].

commit_test_() ->
    Leaf = <<0, 0, 1:16, 0, 0, 0, 0, 0, 0, 2, 0, 0>>,
    [
        ?_assertEqual(
            {ok, #{
                proposals => [{proposal, {remove, 1}}, {reference, ~"ref"}],
                path => undefined
            }},
            fuin_decode:commit(<<12, 1, 3:16, 1:32, 2, 3, "ref", 0>>)
        ),
        ?_assertMatch(
            {ok, #{
                proposals := [],
                path := #{
                    leaf_node := #{source := update},
                    nodes := [
                        #{encryption_key := ~"k", encrypted_path_secret := [{~"e", ~"c"}]},
                        #{encryption_key := ~"l", encrypted_path_secret := []}
                    ]
                }
            }},
            fuin_decode:commit(<<0, 1, Leaf/binary, 10, 1, "k", 4, 1, "e", 1, "c", 1, "l", 0>>)
        ),
        ?_assertEqual({error, malformed}, fuin_decode:commit(<<0, 2>>)),
        ?_assertEqual({error, malformed}, fuin_decode:commit(<<0>>)),
        ?_assertEqual({error, malformed}, fuin_decode:commit(<<1, 0, 0>>)),
        ?_assertEqual({error, malformed}, fuin_decode:commit(<<1, 3, 0>>)),
        ?_assertEqual({error, malformed}, fuin_decode:commit(<<2, 2, 5, 0>>))
    ].

group_secrets_test_() ->
    [
        ?_assertEqual(
            {ok, #{joiner_secret => ~"join", path_secret => undefined, psks => []}},
            fuin_decode:group_secrets(<<4, "join", 0, 0>>)
        ),
        ?_assertEqual(
            {ok, #{
                joiner_secret => ~"join",
                path_secret => ~"path",
                psks => [{external, ~"id", ~"n"}]
            }},
            fuin_decode:group_secrets(<<4, "join", 1, 4, "path", 6, 1, 2, "id", 1, "n">>)
        ),
        ?_assertEqual({error, malformed}, fuin_decode:group_secrets(<<4, "join", 2, 0>>)),
        ?_assertEqual({error, malformed}, fuin_decode:group_secrets(<<4, "join", 0, 1, 9>>)),
        ?_assertEqual({error, malformed}, fuin_decode:group_secrets(<<>>))
    ].

%% Each binary that comes back is its own, so the plaintext can go.
copied_test() ->
    Id = binary:copy(<<1>>, 100),
    Secret = binary:copy(<<2>>, 70),
    Psks =
        <<1, 1:2, 100:14, Id/binary, 1:2, 70:14, Secret/binary, 2, 1, 1:2, 80:14,
            (binary:copy(<<3>>, 80))/binary, 7:64, 1:2, 90:14, (binary:copy(<<4>>, 90))/binary>>,
    Plaintext =
        <<1:2, 70:14, Secret/binary, 1, 1:2, 70:14, Secret/binary, 1:2, (byte_size(Psks)):14,
            Psks/binary>>,
    {ok, #{
        joiner_secret := Joiner,
        path_secret := <<Path/binary>>,
        psks := [{external, External, Nonce}, {resumption, application, Group, 7, Resumed}]
    }} = fuin_decode:group_secrets(Plaintext),
    ?assertEqual(
        [70, 70, 100, 70, 80, 90],
        [binary:referenced_byte_size(B) || B <- [Joiner, Path, External, Nonce, Group, Resumed]]
    ),
    ?assertEqual(Id, External),
    ?assertEqual(Secret, Joiner),
    {ok, #{path_secret := undefined}} = fuin_decode:group_secrets(
        <<1:2, 70:14, Secret/binary, 0, 0>>
    ).

ratchet_tree_test_() ->
    Leaf = <<0, 0, 1:16, 0, 0, 0, 0, 0, 0, 2, 0, 0>>,
    Parent = <<1, "k", 1, "h", 8, 1:32, 3:32>>,
    Nodes = <<1, 1, Leaf/binary, 0, 1, 2, Parent/binary>>,
    [
        ?_assertMatch(
            {ok, [
                {leaf, #{source := update}},
                undefined,
                {parent, #{
                    encryption_key := ~"k", parent_hash := ~"h", unmerged_leaves := [1, 3]
                }}
            ]},
            fuin_decode:ratchet_tree(<<(byte_size(Nodes)), Nodes/binary>>)
        ),
        ?_assertMatch(
            {ok, [{parent, #{unmerged_leaves := []}}]},
            fuin_decode:ratchet_tree(<<5, 1, 2, 0, 0, 0>>)
        ),
        ?_assertEqual(
            {error, malformed},
            fuin_decode:ratchet_tree(<<13, 1, 2, 0, 0, 8, 3:32, 1:32>>)
        ),
        ?_assertEqual(
            {error, malformed},
            fuin_decode:ratchet_tree(<<13, 1, 2, 0, 0, 8, 3:32, 3:32>>)
        ),
        ?_assertEqual({ok, []}, fuin_decode:ratchet_tree(<<0>>)),
        ?_assertEqual({ok, [undefined, undefined]}, fuin_decode:ratchet_tree(<<2, 0, 0>>)),
        ?_assertEqual({error, malformed}, fuin_decode:ratchet_tree(<<1, 2>>)),
        ?_assertEqual({error, malformed}, fuin_decode:ratchet_tree(<<2, 1, 0>>)),
        ?_assertEqual({error, malformed}, fuin_decode:ratchet_tree(<<2, 1, 3>>)),
        ?_assertEqual(
            {error, malformed},
            fuin_decode:ratchet_tree(<<9, 1, 2, 1, "k", 1, "h", 3, 1:24>>)
        )
    ].

welcome_test_() ->
    [
        ?_assertEqual(
            {ok,
                {welcome, #{
                    cipher_suite => 3,
                    secrets => [
                        #{new_member => ~"ref", encrypted_group_secrets => {~"kem", ~"ct"}}
                    ],
                    encrypted_group_info => ~"info"
                }}},
            fuin_decode:message(
                <<1:16, 3:16, 3:16, 11, 3, "ref", 3, "kem", 2, "ct", 4, "info">>
            )
        ),
        ?_assertEqual({error, malformed}, fuin_decode:message(<<1:16, 3:16, 3>>))
    ].

key_package_test_() ->
    Leaf = <<0, 0, 1:16, 0, 0, 0, 0, 0, 0, 2, 0, 0>>,
    [
        ?_assertMatch(
            {ok, #{
                version := 1,
                cipher_suite := 7,
                init_key := ~"init",
                leaf_node := #{source := update},
                extensions := [{2, <<>>}],
                signature := ~"sig"
            }},
            fuin_decode:key_package(<<1:16, 7:16, 4, "init", Leaf/binary, 3, 2:16, 0, 3, "sig">>)
        ),
        ?_assertEqual({error, malformed}, fuin_decode:key_package(<<1:16, 7>>))
    ].

authenticated_content_test_() ->
    Content = <<2, "id", 5:64, 1, 7:32, 1, "a">>,
    Framed = #{
        group_id => ~"id",
        epoch => 5,
        sender => {member, 7},
        authenticated_data => ~"a"
    },
    [
        ?_assertEqual(
            {ok, #{
                wire_format => public_message,
                content => Framed#{content => {application, ~"hi"}},
                auth => #{signature => ~"sig", confirmation_tag => undefined}
            }},
            fuin_decode:authenticated_content(<<1:16, Content/binary, 1, 2, "hi", 3, "sig">>)
        ),
        ?_assertEqual(
            {ok, #{
                wire_format => private_message,
                content => Framed#{content => {commit, #{proposals => [], path => undefined}}},
                auth => #{signature => ~"sig", confirmation_tag => ~"tag"}
            }},
            fuin_decode:authenticated_content(
                <<2:16, Content/binary, 3, 0, 0, 3, "sig", 3, "tag">>
            )
        ),
        ?_assertEqual(
            {error, malformed},
            fuin_decode:authenticated_content(<<0:16, Content/binary, 1, 2, "hi", 3, "sig">>)
        ),
        ?_assertEqual(
            {error, malformed},
            fuin_decode:authenticated_content(<<3:16, Content/binary, 1, 2, "hi", 3, "sig">>)
        ),
        ?_assertEqual(
            {error, malformed},
            fuin_decode:authenticated_content(<<1:16, Content/binary, 1, 2, "hi", 3, "sig", 0>>)
        ),
        ?_assertEqual(
            {error, malformed},
            fuin_decode:authenticated_content(<<1:16, Content/binary, 1, 2, "hi", 3, "si">>)
        ),
        ?_assertEqual({error, malformed}, fuin_decode:authenticated_content(<<1>>))
    ].

private_content_test_() ->
    Auth = #{signature => ~"sig", confirmation_tag => undefined},
    [
        ?_assertEqual(Result, fuin_decode:private_content(Type, Bin))
     || {Type, Bin, Result} <- [
            {application, <<2, "hi", 3, "sig">>, {ok, {application, ~"hi"}, Auth}},
            {application, <<2, "hi", 3, "sig", 0, 0, 0>>, {ok, {application, ~"hi"}, Auth}},
            {application, <<2, "hi", 3, "sig", 0, 1, 0>>, {error, malformed}},
            {application, <<2, "hi", 3, "sig", 0, 0, 128>>, {error, malformed}},
            {application, <<2, "hi", 3, "si">>, {error, malformed}},
            {application, <<2, "h">>, {error, malformed}},
            {application, <<>>, {error, malformed}},
            {proposal, <<3:16, 6:32, 3, "sig">>, {ok, {proposal, {remove, 6}}, Auth}},
            {proposal, <<3:16, 6:32, 3, "sig", 0>>, {ok, {proposal, {remove, 6}}, Auth}},
            {proposal, <<9:16, 6:32, 3, "sig">>, {error, malformed}},
            {
                commit,
                <<0, 0, 3, "sig", 3, "tag", 0, 0>>,
                {ok, {commit, #{proposals => [], path => undefined}}, Auth#{
                    confirmation_tag := ~"tag"
                }}
            },
            {commit, <<0, 0, 3, "sig">>, {error, malformed}},
            {commit, <<0, 2, 3, "sig", 3, "tag">>, {error, malformed}}
        ]
    ].

sender_data_test_() ->
    [
        ?_assertEqual(
            {ok, #{leaf => 7, generation => 9, reuse_guard => ~"abcd"}},
            fuin_decode:sender_data(<<7:32, 9:32, "abcd">>)
        ),
        ?_assertEqual({error, malformed}, fuin_decode:sender_data(<<7:32, 9:32, "abc">>)),
        ?_assertEqual({error, malformed}, fuin_decode:sender_data(<<7:32, 9:32, "abcde">>)),
        ?_assertEqual({error, malformed}, fuin_decode:sender_data(<<>>))
    ].

%% A tree is read up to a number of nodes and no further.
limit_test_() ->
    Parent = <<1, 2, 1, "k", 1, "h", 0>>,
    Three = <<0, Parent/binary, 0>>,
    Tree = <<(byte_size(Three)), Three/binary>>,
    Read = [
        undefined,
        {parent, #{encryption_key => ~"k", parent_hash => ~"h", unmerged_leaves => []}},
        undefined
    ],
    [
        ?_assertEqual({ok, Read}, fuin_decode:ratchet_tree(Tree, 3)),
        ?_assertEqual({ok, Read}, fuin_decode:ratchet_tree(Tree, 4)),
        ?_assertEqual({error, too_large}, fuin_decode:ratchet_tree(Tree, 2)),
        ?_assertEqual({error, too_large}, fuin_decode:ratchet_tree(Tree, 1)),
        ?_assertEqual({error, too_large}, fuin_decode:ratchet_tree(Tree, 0)),
        ?_assertEqual({ok, []}, fuin_decode:ratchet_tree(<<0>>, 0)),
        ?_assertEqual({ok, [undefined]}, fuin_decode:ratchet_tree(<<1, 0>>, 1)),
        ?_assertEqual({error, malformed}, fuin_decode:ratchet_tree(<<1, 0, 0>>, 8)),
        ?_assertEqual({error, malformed}, fuin_decode:ratchet_tree(<<2, 0>>, 8)),
        ?_assertEqual({error, malformed}, fuin_decode:ratchet_tree(<<>>, 8)),
        ?_assertEqual({error, malformed}, fuin_decode:ratchet_tree(<<3, 0, 0, 2>>, 8)),
        ?_assertEqual({error, malformed}, fuin_decode:ratchet_tree(<<3, 0, 1, 3>>, 8)),
        ?_assertEqual({error, too_large}, fuin_decode:ratchet_tree(<<3, 0, 0, 2>>, 2)),
        ?_assertEqual(
            fuin_decode:ratchet_tree(Tree), fuin_decode:ratchet_tree(Tree, 3)
        )
    ].

required_capabilities_test_() ->
    Required = #{extensions => [3, 16#F001], proposals => [9], credentials => []},
    Encoded = fuin_encode:required_capabilities(Required),
    [
        ?_assertEqual({ok, Required}, fuin_decode:required_capabilities(Encoded)),
        ?_assertEqual(
            {ok, #{extensions => [], proposals => [], credentials => [1, 2]}},
            fuin_decode:required_capabilities(<<0, 0, 4, 1:16, 2:16>>)
        ),
        ?_assertEqual({error, malformed}, fuin_decode:required_capabilities(<<Encoded/binary, 0>>)),
        ?_assertEqual({error, malformed}, fuin_decode:required_capabilities(<<0, 0>>)),
        ?_assertEqual({error, malformed}, fuin_decode:required_capabilities(<<0>>)),
        ?_assertEqual({error, malformed}, fuin_decode:required_capabilities(<<>>)),
        ?_assertEqual({error, malformed}, fuin_decode:required_capabilities(<<1, 3, 0, 0>>)),
        ?_assertEqual({error, malformed}, fuin_decode:required_capabilities(<<0, 3, 0, 0, 1, 0>>)),
        ?_assertEqual({error, malformed}, fuin_decode:required_capabilities(<<0, 0, 3, 0, 1, 0>>))
    ].
