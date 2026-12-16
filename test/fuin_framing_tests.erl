-module(fuin_framing_tests).

-include_lib("eunit/include/eunit.hrl").

vector_test_() ->
    [
        {
            integer_to_list(fuin_vectors:int(V, ~"cipher_suite")),
            [
                ?_test(received_public(V, ~"proposal")),
                ?_test(received_public(V, ~"commit")),
                ?_test(sent_public(V, ~"proposal")),
                ?_test(sent_public(V, ~"commit")),
                ?_test(no_public_application(V)),
                ?_test(received_private(V, ~"proposal")),
                ?_test(received_private(V, ~"commit")),
                ?_test(received_private(V, ~"application")),
                ?_test(sent_private(V, ~"proposal")),
                ?_test(sent_private(V, ~"commit")),
                ?_test(sent_private(V, ~"application"))
            ]
        }
     || V <- fuin_vectors:load("message-protection")
    ].

received_public(V, Kind) ->
    Suite = fuin_vectors:suite(V),
    {ok, {public_message, Message}, <<>>} = fuin_decode:message(
        fuin_vectors:hex(V, <<Kind/binary, "_pub">>)
    ),
    ?assertEqual(
        ok,
        fuin_framing:check_public(
            Suite,
            fuin_vectors:hex(V, ~"membership_key"),
            fuin_vectors:hex(V, ~"signature_pub"),
            Message,
            context(V)
        )
    ),
    ?assertMatch(#{content := #{sender := {member, 1}}}, Message),
    #{content := #{content := Body}} = Message,
    ?assertEqual(body(V, Kind), Body).

sent_public(V, Kind) ->
    Suite = fuin_vectors:suite(V),
    Key = fuin_vectors:hex(V, ~"membership_key"),
    Content = content(V, Kind),
    Auth = auth(V, public_message, Content),
    {ok, Message} = fuin_framing:public(Suite, Key, Content, Auth, context(V)),
    {ok, {public_message, Read}, <<>>} = fuin_decode:message(
        fuin_encode:message({public_message, Message})
    ),
    ?assertEqual(Message, Read),
    ?assertEqual(
        ok,
        fuin_framing:check_public(
            Suite, Key, fuin_vectors:hex(V, ~"signature_pub"), Read, context(V)
        )
    ).

no_public_application(V) ->
    Content = content(V, ~"application"),
    ?assertEqual(
        {error, application},
        fuin_framing:public(
            fuin_vectors:suite(V),
            fuin_vectors:hex(V, ~"membership_key"),
            Content,
            auth(V, public_message, Content),
            context(V)
        )
    ).

received_private(V, Kind) ->
    {ok, {private_message, Message}, <<>>} = fuin_decode:message(
        fuin_vectors:hex(V, <<Kind/binary, "_priv">>)
    ),
    {ok, Content, _, _} = unprotected(V, Message),
    ?assertMatch(#{sender := {member, 1}}, Content),
    #{content := Body} = Content,
    ?assertEqual(body(V, Kind), Body).

sent_private(V, Kind) ->
    Suite = fuin_vectors:suite(V),
    Content = content(V, Kind),
    Auth = auth(V, private_message, Content),
    {Message, _} = fuin_framing:private(
        Suite, tree(V), fuin_vectors:hex(V, ~"sender_data_secret"), Content, Auth, 7
    ),
    {ok, {private_message, Read}, <<>>} = fuin_decode:message(
        fuin_encode:message({private_message, Message})
    ),
    ?assertEqual(Message, Read),
    ?assertMatch({ok, Content, Auth, _}, unprotected(V, Read)).

unprotected(V, Message) ->
    Suite = fuin_vectors:suite(V),
    {ok, #{leaf := 1} = SenderData} = fuin_framing:sender_data(
        Suite, fuin_vectors:hex(V, ~"sender_data_secret"), Message
    ),
    fuin_framing:open_private(
        Suite, tree(V), Message, SenderData, fuin_vectors:hex(V, ~"signature_pub"), context(V)
    ).

tree(V) ->
    fuin_secret_tree:new(fuin_vectors:suite(V), 2, fuin_vectors:hex(V, ~"encryption_secret")).

context(V) ->
    #{
        version => 1,
        cipher_suite => fuin_vectors:int(V, ~"cipher_suite"),
        group_id => fuin_vectors:hex(V, ~"group_id"),
        epoch => fuin_vectors:int(V, ~"epoch"),
        tree_hash => fuin_vectors:hex(V, ~"tree_hash"),
        confirmed_transcript_hash => fuin_vectors:hex(V, ~"confirmed_transcript_hash"),
        extensions => []
    }.

content(V, Kind) ->
    #{
        group_id => fuin_vectors:hex(V, ~"group_id"),
        epoch => fuin_vectors:int(V, ~"epoch"),
        sender => {member, 1},
        authenticated_data => ~"authenticated",
        content => body(V, Kind)
    }.

body(V, ~"proposal") ->
    {ok, Proposal, <<>>} = fuin_decode:proposal(fuin_vectors:hex(V, ~"proposal")),
    {proposal, Proposal};
body(V, ~"commit") ->
    {ok, Commit, <<>>} = fuin_decode:commit(fuin_vectors:hex(V, ~"commit")),
    {commit, Commit};
body(V, ~"application") ->
    {application, fuin_vectors:hex(V, ~"application")}.

auth(V, Wire, #{content := Body} = Content) ->
    Signature = fuin_framing:sign(
        fuin_vectors:suite(V), fuin_vectors:hex(V, ~"signature_priv"), Wire, Content, context(V)
    ),
    Tag =
        case Body of
            {commit, _} -> ~"confirmation tag";
            _ -> undefined
        end,
    #{signature => Signature, confirmation_tag => Tag}.

%% One group of two on suite 1, with the keys of leaf 1.
-record(group, {suite, context, public, private, membership, sender_data, tree}).

group() ->
    group(1).

group(Id) ->
    {ok, #{sig := Sig} = Suite} = fuin_suite:find(Id),
    {Public, Private} = key_pair(Sig),
    #group{
        suite = Suite,
        context = #{
            version => 1,
            cipher_suite => Id,
            group_id => ~"group",
            epoch => 3,
            tree_hash => ~"tree hash",
            confirmed_transcript_hash => ~"transcript hash",
            extensions => []
        },
        public = Public,
        private = Private,
        membership = binary:copy(<<7>>, fuin_suite:nh(Suite)),
        sender_data = binary:copy(<<8>>, fuin_suite:nh(Suite)),
        tree = fuin_secret_tree:new(Suite, 2, binary:copy(<<9>>, fuin_suite:nh(Suite)))
    }.

key_pair(ed25519) -> crypto:generate_key(eddsa, ed25519);
key_pair(ed448) -> crypto:generate_key(eddsa, ed448);
key_pair(p256) -> crypto:generate_key(ecdh, secp256r1);
key_pair(p384) -> crypto:generate_key(ecdh, secp384r1);
key_pair(p521) -> crypto:generate_key(ecdh, secp521r1).

framed(Sender, Body) ->
    #{
        group_id => ~"group",
        epoch => 3,
        sender => Sender,
        authenticated_data => ~"data",
        content => Body
    }.

signed(#group{suite = Suite, private = Private, context = Context}, Wire, Content) ->
    #{content := Body} = Content,
    Tag =
        case Body of
            {commit, _} -> ~"tag";
            _ -> undefined
        end,
    #{
        signature => fuin_framing:sign(Suite, Private, Wire, Content, Context),
        confirmation_tag => Tag
    }.

public(Group, Content) ->
    #group{suite = Suite, membership = Key, context = Context} = Group,
    {ok, Message} = fuin_framing:public(
        Suite, Key, Content, signed(Group, public_message, Content), Context
    ),
    Message.

checked(#group{suite = Suite, membership = Key, public = Public, context = Context}, Message) ->
    fuin_framing:check_public(Suite, Key, Public, Message, Context).

public_test_() ->
    Group = #group{context = Context} = group(),
    Remove = {proposal, {remove, 0}},
    Message = #{auth := Auth} = public(Group, framed({member, 1}, Remove)),
    #{membership_tag := Tag} = Message,
    Other = group(),
    [
        ?_assertEqual(ok, checked(Group, Message)),
        ?_assertEqual(32, byte_size(Tag)),
        ?_assertEqual(
            {error, membership_tag}, checked(Group#group{membership = ~"other key"}, Message)
        ),
        ?_assertEqual(
            {error, membership_tag}, checked(Group, Message#{membership_tag := undefined})
        ),
        ?_assertEqual(
            {error, membership_tag},
            checked(Group, Message#{membership_tag := binary:part(Tag, 0, 31)})
        ),
        ?_assertEqual(
            {error, membership_tag},
            checked(Group, Message#{content := framed({member, 0}, Remove)})
        ),
        ?_assertEqual(
            {error, membership_tag},
            checked(Group, Message#{auth := Auth#{signature := ~"other"}})
        ),
        ?_assertEqual(
            {error, membership_tag},
            checked(Group#group{context = Context#{epoch := 4}}, Message)
        ),
        ?_assertEqual(
            {error, signature}, checked(Group#group{public = Other#group.public}, Message)
        ),
        ?_assertEqual(
            {error, application},
            checked(Group, Message#{content := framed({member, 1}, {application, ~"hi"})})
        )
    ].

%% A sender outside the group has no membership tag. An external sender and a
%% new member proposing do not sign the group context; a new member committing
%% does.
outside_test_() ->
    Group = #group{context = Context} = group(),
    Later = Group#group{context = Context#{epoch := 4}},
    Remove = {proposal, {remove, 0}},
    Commit = {commit, #{proposals => [], path => undefined}},
    [
        ?_test(
            begin
                Message = public(Group, framed(Sender, Body)),
                ?assertMatch(#{membership_tag := undefined}, Message),
                ?assertEqual(ok, checked(Group, Message)),
                ?assertEqual(ok, checked(Group#group{membership = ~"other key"}, Message)),
                ?assertEqual(Bound, checked(Later, Message)),
                ?assertEqual(
                    {error, signature},
                    checked(Group, Message#{content := framed(Sender, Tampered)})
                )
            end
        )
     || {Sender, Body, Tampered, Bound} <- [
            {{external, 2}, Remove, {proposal, {remove, 1}}, ok},
            {new_member_proposal, Remove, {proposal, {remove, 1}}, ok},
            {new_member_commit, Commit,
                {commit, #{proposals => [{reference, ~"r"}], path => undefined}},
                {error, signature}}
        ]
    ].

member_signs_context_test() ->
    Group = #group{context = Context, membership = Key, suite = Suite} = group(),
    Content = framed({member, 1}, {proposal, {remove, 0}}),
    Auth = signed(Group, public_message, Content),
    Later = Context#{epoch := 4},
    {ok, Message} = fuin_framing:public(Suite, Key, Content, Auth, Later),
    ?assertEqual({error, signature}, checked(Group#group{context = Later}, Message)).

wire_format_test() ->
    Group = #group{suite = Suite, membership = Key, context = Context} = group(),
    Content = framed({member, 1}, {proposal, {remove, 0}}),
    {ok, Message} = fuin_framing:public(
        Suite, Key, Content, signed(Group, private_message, Content), Context
    ),
    ?assertEqual({error, signature}, checked(Group, Message)),
    {Private, _} = private(Group, Content, signed(Group, public_message, Content), 0),
    ?assertEqual({error, signature}, opened(Group, Private)).

private(#group{suite = Suite, tree = Tree, sender_data = Secret}, Content, Auth, Padding) ->
    fuin_framing:private(Suite, Tree, Secret, Content, Auth, Padding).

sent(Group, Body) ->
    sent(Group, Body, 0).

sent(Group, Body, Padding) ->
    Content = framed({member, 1}, Body),
    private(Group, Content, signed(Group, private_message, Content), Padding).

opened(Group, Message) ->
    opened(Group, Group#group.tree, Message).

opened(
    #group{suite = Suite, sender_data = Secret, public = Public, context = Context}, Tree, Message
) ->
    maybe
        {ok, SenderData} ?= fuin_framing:sender_data(Suite, Secret, Message),
        fuin_framing:open_private(Suite, Tree, Message, SenderData, Public, Context)
    end.

private_test_() ->
    [
        {integer_to_list(Id), ?_test(round_trip(group(Id), Body))}
     || Id <- lists:seq(1, 7),
        Body <- [
            {application, ~"hello"},
            {application, <<>>},
            {proposal, {remove, 0}},
            {commit, #{proposals => [{reference, ~"ref"}], path => undefined}}
        ]
    ].

round_trip(Group, {Type, _} = Body) ->
    {Message, _} = sent(Group, Body),
    ?assertMatch(
        #{
            group_id := ~"group",
            epoch := 3,
            content_type := Type,
            authenticated_data := ~"data"
        },
        Message
    ),
    {ok, Content, Auth, _} = opened(Group, Message),
    ?assertEqual(framed({member, 1}, Body), Content),
    Tag =
        case Type of
            commit -> ~"tag";
            _ -> undefined
        end,
    ?assertMatch(#{signature := <<_, _/binary>>, confirmation_tag := Tag}, Auth).

generations_test() ->
    Group = #group{suite = Suite, sender_data = Secret, tree = Tree} = group(),
    {First, Tree1} = sent(Group, {application, ~"one"}),
    {Second, Tree2} = sent(Group#group{tree = Tree1}, {application, ~"two"}),
    {Handshake, _} = sent(Group#group{tree = Tree2}, {proposal, {remove, 0}}),
    ?assertMatch({ok, #{generation := 0}}, fuin_framing:sender_data(Suite, Secret, First)),
    ?assertMatch({ok, #{generation := 1}}, fuin_framing:sender_data(Suite, Secret, Second)),
    ?assertMatch({ok, #{generation := 0}}, fuin_framing:sender_data(Suite, Secret, Handshake)),
    {ok, #{content := {application, ~"two"}}, _, Received1} = opened(Group, Tree, Second),
    {ok, #{content := {application, ~"one"}}, _, Received2} = opened(Group, Received1, First),
    ?assertEqual({error, used}, opened(Group, Received2, First)),
    ?assertEqual({error, used}, opened(Group, Received2, Second)),
    ?assertMatch(
        {ok, #{content := {proposal, {remove, 0}}}, _, _}, opened(Group, Received2, Handshake)
    ).

%% The same tree gives the same key and nonce. The reuse guard keeps the
%% nonce that reaches the AEAD apart.
reuse_guard_test() ->
    Group = #group{suite = Suite, sender_data = Secret} = group(),
    {First, _} = sent(Group, {application, ~"same"}),
    {Second, _} = sent(Group, {application, ~"same"}),
    {ok, #{generation := 0, reuse_guard := Guard1}} =
        fuin_framing:sender_data(Suite, Secret, First),
    {ok, #{generation := 0, reuse_guard := Guard2}} =
        fuin_framing:sender_data(Suite, Secret, Second),
    ?assertNotEqual(Guard1, Guard2),
    ?assertNotEqual(maps:get(ciphertext, First), maps:get(ciphertext, Second)),
    ?assertMatch({ok, _, _, _}, opened(Group, First)),
    ?assertMatch({ok, _, _, _}, opened(Group, Second)).

padding_test() ->
    Group = group(),
    {Plain, _} = sent(Group, {application, ~"padded"}, 0),
    {Padded, _} = sent(Group, {application, ~"padded"}, 100),
    ?assertEqual(
        byte_size(maps:get(ciphertext, Plain)) + 100, byte_size(maps:get(ciphertext, Padded))
    ),
    ?assertMatch({ok, #{content := {application, ~"padded"}}, _, _}, opened(Group, Padded)).

tampered_test_() ->
    Group = #group{context = Context} = group(),
    {Message, _} = sent(Group, {application, ~"hello"}),
    #{ciphertext := Ciphertext, encrypted_sender_data := SenderData} = Message,
    Other = group(),
    [
        ?_assertMatch({ok, _, _, _}, opened(Group, Message)),
        ?_assertEqual({error, decrypt}, opened(Group, Message#{ciphertext := flip(Ciphertext, 0)})),
        ?_assertEqual(
            {error, decrypt},
            opened(Group, Message#{ciphertext := flip(Ciphertext, byte_size(Ciphertext) - 1)})
        ),
        ?_assertEqual(
            {error, decrypt},
            opened(Group, Message#{encrypted_sender_data := flip(SenderData, 0)})
        ),
        ?_assertEqual({error, decrypt}, opened(Group, Message#{epoch := 4})),
        ?_assertEqual({error, decrypt}, opened(Group, Message#{group_id := ~"other"})),
        ?_assertEqual({error, decrypt}, opened(Group, Message#{content_type := proposal})),
        ?_assertEqual({error, decrypt}, opened(Group, Message#{authenticated_data := ~"other"})),
        ?_assertEqual({error, decrypt}, opened(Group, Message#{ciphertext := <<>>})),
        ?_assertEqual(
            {error, decrypt},
            opened(Group, Message#{ciphertext := binary:part(Ciphertext, 0, 15)})
        ),
        ?_assertEqual(
            {error, decrypt}, opened(Group#group{sender_data = ~"other secret"}, Message)
        ),
        ?_assertEqual(
            {error, decrypt},
            opened(Group, fuin_secret_tree:new(Group#group.suite, 2, ~"other"), Message)
        ),
        ?_assertEqual(
            {error, signature}, opened(Group#group{public = Other#group.public}, Message)
        ),
        ?_assertEqual(
            {error, signature}, opened(Group#group{context = Context#{epoch := 4}}, Message)
        )
    ].

flip(Bin, Position) ->
    <<Before:Position/binary, Byte, After/binary>> = Bin,
    <<Before/binary, (Byte bxor 1), After/binary>>.

%% What a member could send that an outsider could not: sender data and
%% content that decrypt but are wrong inside.
inside_test_() ->
    Group = #group{suite = Suite, sender_data = Secret, tree = Tree, public = Public} = group(),
    Context = Group#group.context,
    {Message, _} = sent(Group, {application, ~"hello"}),
    {ok, SenderData} = fuin_framing:sender_data(Suite, Secret, Message),
    Open = fun(Changed) ->
        fuin_framing:open_private(Suite, Tree, Message, Changed, Public, Context)
    end,
    Sealed = fun(Plaintext) ->
        {ok, 0, Key, <<Head:32, Tail/binary>>, _} = fuin_secret_tree:next(Tree, 1, application),
        #{reuse_guard := <<Guard:32>>} = SenderData,
        Message#{
            ciphertext := fuin_suite:seal(
                Suite,
                Key,
                <<(Head bxor Guard):32, Tail/binary>>,
                fuin_encode:content_aad(~"group", 3, application, ~"data"),
                Plaintext
            )
        }
    end,
    Content = framed({member, 1}, {application, ~"hello"}),
    Auth = signed(Group, private_message, Content),
    Plain = fuin_encode:private_content({application, ~"hello"}, Auth, 0),
    WithSenderData = fun(Changed, Plaintext) ->
        {Key, Nonce} = fuin_key_schedule:sender_data(
            Suite, Secret, maps:get(ciphertext, Changed)
        ),
        Changed#{
            encrypted_sender_data := fuin_suite:seal(
                Suite,
                Key,
                Nonce,
                fuin_encode:sender_data_aad(~"group", 3, application),
                Plaintext
            )
        }
    end,
    [
        ?_assertMatch({ok, _, _, _}, Open(SenderData)),
        ?_assertEqual({error, decrypt}, Open(SenderData#{leaf := 0})),
        ?_assertEqual({error, no_leaf}, Open(SenderData#{leaf := 2})),
        ?_assertEqual({error, decrypt}, Open(SenderData#{generation := 1})),
        ?_assertEqual({error, too_far}, Open(SenderData#{generation := 1001})),
        ?_assertEqual({error, decrypt}, Open(SenderData#{reuse_guard := <<0, 0, 0, 0>>})),
        ?_assertMatch(
            {ok, _, _, _},
            opened(Group, WithSenderData(Sealed(Plain), fuin_encode:sender_data(SenderData)))
        ),
        ?_assertMatch(
            {ok, _, _, _},
            opened(
                Group,
                WithSenderData(Sealed(<<Plain/binary, 0, 0>>), fuin_encode:sender_data(SenderData))
            )
        ),
        ?_assertEqual(
            {error, malformed},
            opened(
                Group,
                WithSenderData(Sealed(<<Plain/binary, 0, 1>>), fuin_encode:sender_data(SenderData))
            )
        ),
        ?_assertEqual(
            {error, malformed},
            opened(Group, WithSenderData(Sealed(<<>>), fuin_encode:sender_data(SenderData)))
        ),
        ?_assertEqual(
            {error, decrypt},
            fuin_framing:sender_data(
                Suite,
                Secret,
                WithSenderData(
                    Message#{ciphertext := binary:copy(<<1>>, 15)},
                    fuin_encode:sender_data(SenderData)
                )
            )
        ),
        ?_assertEqual(
            {ok, SenderData},
            fuin_framing:sender_data(
                Suite,
                Secret,
                WithSenderData(
                    Message#{ciphertext := binary:copy(<<1>>, 16)},
                    fuin_encode:sender_data(SenderData)
                )
            )
        ),
        ?_assertEqual(
            {error, malformed},
            fuin_framing:sender_data(
                Suite, Secret, WithSenderData(Message, <<1:32, 0:32, 0:24>>)
            )
        ),
        ?_assertEqual(
            {error, malformed},
            fuin_framing:sender_data(
                Suite, Secret, WithSenderData(Message, <<1:32, 0:32, 0:40>>)
            )
        )
    ].

not_a_member_test_() ->
    Group = group(),
    [
        ?_assertError(
            badarg,
            private(
                Group,
                framed(Sender, {proposal, {remove, 0}}),
                #{signature => ~"sig", confirmation_tag => undefined},
                0
            )
        )
     || Sender <- [{external, 0}, new_member_proposal, new_member_commit, {member, 2}]
    ].

bare_test_() ->
    Group = #group{suite = Suite, tree = Tree, sender_data = Secret, context = Context} = group(),
    Content = framed({member, 1}, {application, ~"SECRET"}),
    Auth = signed(Group, private_message, Content),
    {Message, _} = sent(Group, {application, ~"hello"}),
    {ok, SenderData} = fuin_framing:sender_data(Suite, Secret, Message),
    [
        ?_assertEqual(badarg, fuin_vectors:bare(fuin_framing, Function, Args))
     || {Function, Args} <- [
            {private, [Suite, Tree, Secret, Content, Auth, -1]},
            {private, [Suite, Tree, Secret, Content, Auth, many]},
            {private, [Suite, Tree, Secret, Content, #{}, 0]},
            {private, [Suite, Tree, Secret, Content#{sender := new_member_commit}, Auth, 0]},
            {private, [Suite, Tree, not_a_secret, Content, Auth, 0]},
            {private, [Suite, not_a_tree, Secret, Content, Auth, 0]},
            {private, [#{}, Tree, Secret, Content, Auth, 0]},
            {sender_data, [Suite, Secret, #{}]},
            {sender_data, [Suite, not_a_secret, Message]},
            {sender_data, [#{}, Secret, Message]},
            {open_private, [Suite, Tree, #{}, SenderData, ~"key", Context]},
            {open_private, [Suite, Tree, Message, #{}, ~"key", Context]},
            {open_private, [Suite, not_a_tree, Message, SenderData, ~"key", Context]},
            {open_private, [#{}, Tree, Message, SenderData, ~"key", Context]}
        ]
    ].
