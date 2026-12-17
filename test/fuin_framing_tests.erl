-module(fuin_framing_tests).

-include_lib("eunit/include/eunit.hrl").

%% A group of two, with the keys of leaf 1.
-record(group, {suite, context, sig_public, sig_private, membership, sender_data, tree}).

vector_test_() ->
    [
        {
            integer_to_list(fuin_vectors:int(V, ~"cipher_suite")),
            [
                ?_test(received_public(V, ~"proposal")),
                ?_test(received_public(V, ~"commit")),
                ?_test(sent_public(V, ~"proposal")),
                ?_test(sent_public(V, ~"commit")),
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
    {ok, {public_message, Message}} = fuin_decode:message(
        fuin_vectors:hex(V, <<Kind/binary, "_pub">>)
    ),
    {ok, Signed} = fuin_framing:check_public(
        Suite,
        fuin_vectors:hex(V, ~"membership_key"),
        fuin_vectors:hex(V, ~"signature_pub"),
        Message,
        context(V)
    ),
    #{content := Content, auth := Auth} = Message,
    ?assertEqual(#{wire_format => public_message, content => Content, auth => Auth}, Signed),
    ?assertMatch(#{sender := {member, 1}}, Content),
    ?assertEqual(body(V, Kind), maps:get(content, Content)).

sent_public(V, Kind) ->
    Suite = fuin_vectors:suite(V),
    Key = fuin_vectors:hex(V, ~"membership_key"),
    Signed = signed(V, public_message, Kind),
    Message = fuin_framing:public(Suite, Key, Signed, context(V)),
    {ok, {public_message, Read}} = fuin_decode:message(
        fuin_encode:message({public_message, Message})
    ),
    ?assertEqual(Message, Read),
    ?assertEqual(
        {ok, Signed},
        fuin_framing:check_public(
            Suite, Key, fuin_vectors:hex(V, ~"signature_pub"), Read, context(V)
        )
    ).

received_private(V, Kind) ->
    {ok, {private_message, Message}} = fuin_decode:message(
        fuin_vectors:hex(V, <<Kind/binary, "_priv">>)
    ),
    {ok, #{wire_format := private_message, content := Content}, _} = unprotected(V, Message),
    ?assertMatch(#{sender := {member, 1}}, Content),
    ?assertEqual(body(V, Kind), maps:get(content, Content)).

sent_private(V, Kind) ->
    Suite = fuin_vectors:suite(V),
    Signed = signed(V, private_message, Kind),
    {Message, _} = fuin_framing:private(
        Suite, tree(V), fuin_vectors:hex(V, ~"sender_data_secret"), Signed, 7
    ),
    {ok, {private_message, Read}} = fuin_decode:message(
        fuin_encode:message({private_message, Message})
    ),
    ?assertEqual(Message, Read),
    ?assertMatch({ok, Signed, _}, unprotected(V, Read)).

unprotected(V, Message) ->
    Suite = fuin_vectors:suite(V),
    {ok, #{leaf := 1} = SenderData} = fuin_framing:open_sender(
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

body(V, ~"proposal") ->
    {ok, Proposal} = fuin_decode:proposal(fuin_vectors:hex(V, ~"proposal")),
    {proposal, Proposal};
body(V, ~"commit") ->
    {ok, Commit} = fuin_decode:commit(fuin_vectors:hex(V, ~"commit")),
    {commit, Commit};
body(V, ~"application") ->
    {application, fuin_vectors:hex(V, ~"application")}.

signed(V, Wire, Kind) when is_binary(Kind) ->
    Content = #{
        group_id => fuin_vectors:hex(V, ~"group_id"),
        epoch => fuin_vectors:int(V, ~"epoch"),
        sender => {member, 1},
        authenticated_data => ~"authenticated",
        content => body(V, Kind)
    },
    confirmed(
        fuin_framing:sign(
            fuin_vectors:suite(V), fuin_vectors:hex(V, ~"signature_priv"), Wire, Content, context(V)
        )
    );
signed(#group{suite = Suite, sig_private = Private, context = Context}, Wire, Content) ->
    confirmed(fuin_framing:sign(Suite, Private, Wire, Content, Context)).

confirmed(#{content := #{content := {commit, _}}, auth := Auth} = Signed) ->
    Signed#{auth := Auth#{confirmation_tag := ~"confirmation tag"}};
confirmed(Signed) ->
    Signed.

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
        sig_public = Public,
        sig_private = Private,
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

leaf() ->
    #{
        encryption_key => ~"encryption key",
        signature_key => ~"signature key",
        credential => {basic, ~"joiner"},
        capabilities => #{
            versions => [1],
            cipher_suites => [1],
            extensions => [],
            proposals => [],
            credentials => [1]
        },
        source => {key_package, 1, 2},
        extensions => [],
        signature => ~"signature"
    }.

add() ->
    {proposal,
        {add, #{
            version => 1,
            cipher_suite => 1,
            init_key => ~"init key",
            leaf_node => leaf(),
            extensions => [],
            signature => ~"signature"
        }}}.

commit() ->
    {commit, #{proposals => [], path => undefined}}.

public(Group, Content) ->
    #group{suite = Suite, membership = Key, context = Context} = Group,
    fuin_framing:public(Suite, Key, signed(Group, public_message, Content), Context).

checked(#group{suite = Suite, membership = Key, sig_public = Public, context = Context}, Message) ->
    fuin_framing:check_public(Suite, Key, Public, Message, Context).

public_test_() ->
    Group = #group{context = Context} = group(),
    Remove = {proposal, {remove, 0}},
    Content = framed({member, 1}, Remove),
    Signed = signed(Group, public_message, Content),
    Message = #{auth := Auth} = public(Group, Content),
    #{membership_tag := Tag} = Message,
    Other = group(),
    [
        ?_assertEqual({ok, Signed}, checked(Group, Message)),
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
            checked(Group#group{context = Context#{tree_hash := ~"other"}}, Message)
        ),
        ?_assertEqual(
            {error, epoch}, checked(Group#group{context = Context#{epoch := 4}}, Message)
        ),
        ?_assertEqual(
            {error, epoch}, checked(Group#group{context = Context#{group_id := ~"other"}}, Message)
        ),
        ?_assertEqual(
            {error, signature}, checked(Group#group{sig_public = Other#group.sig_public}, Message)
        ),
        ?_assertEqual(
            {error, application},
            checked(Group, Message#{content := framed({member, 1}, {application, ~"hi"})})
        ),
        ?_assertEqual(
            {error, application},
            checked(Group, Message#{content := framed({external, 0}, {application, ~"hi"})})
        )
    ].

%% A sender outside the group has no membership tag. An external sender and a
%% new member proposing do not sign the group context, so only the group and
%% epoch they name bind them; a new member committing does sign it.
outside_test_() ->
    Group = #group{context = Context} = group(),
    Moved = Group#group{context = Context#{tree_hash := ~"other"}},
    [
        ?_test(
            begin
                Content = framed(Sender, Body),
                Message = public(Group, Content),
                Signed = signed(Group, public_message, Content),
                ?assertMatch(#{membership_tag := undefined}, Message),
                ?assertEqual({ok, Signed}, checked(Group, Message)),
                ?assertEqual(
                    {ok, Signed}, checked(Group#group{membership = ~"other key"}, Message)
                ),
                ?assertEqual(Bound, element(1, checked(Moved, Message))),
                ?assertEqual(
                    {error, epoch}, checked(Group#group{context = Context#{epoch := 4}}, Message)
                ),
                ?assertEqual(
                    {error, epoch},
                    checked(Group#group{context = Context#{group_id := ~"other"}}, Message)
                ),
                ?assertEqual(
                    {error, membership_tag}, checked(Group, Message#{membership_tag := ~"tag"})
                ),
                ?assertEqual(
                    {error, signature},
                    checked(Group, Message#{content := Content#{authenticated_data := ~"other"}})
                )
            end
        )
     || {Sender, Body, Bound} <- [
            {{external, 2}, {proposal, {remove, 0}}, ok},
            {{external, 2}, add(), ok},
            {{external, 2}, {proposal, {psk, {external, ~"id", ~"nonce"}}}, ok},
            {
                {external, 2},
                {proposal,
                    {reinit, #{
                        group_id => ~"next", version => 1, cipher_suite => 1, extensions => []
                    }}},
                ok
            },
            {{external, 2}, {proposal, {group_context_extensions, []}}, ok},
            {new_member_proposal, add(), ok},
            {new_member_commit, commit(), error}
        ]
    ].

%% Who may send what, sections 6.1 and 12.1.8.
sender_test_() ->
    Group = #group{suite = Suite, sig_private = Private, context = Context} = group(),
    Commit = commit(),
    [
        [
            ?_assertEqual(
                {error, sender},
                checked(Group, #{
                    content => framed(Sender, Body),
                    auth => #{signature => ~"signature", confirmation_tag => tag(Body)},
                    membership_tag => undefined
                })
            ),
            ?_assertError(
                badarg,
                fuin_framing:sign(Suite, Private, public_message, framed(Sender, Body), Context)
            )
        ]
     || {Sender, Body} <- [
            {{external, 0}, Commit},
            {{external, 0}, {proposal, {update, leaf()}}},
            {{external, 0}, {proposal, {external_init, ~"kem output"}}},
            {new_member_proposal, {proposal, {remove, 0}}},
            {new_member_proposal, {proposal, {update, leaf()}}},
            {new_member_proposal, Commit},
            {new_member_commit, {proposal, {remove, 0}}},
            {new_member_commit, add()}
        ]
    ] ++
        [
            ?_assertError(
                badarg,
                fuin_framing:sign(Suite, Private, private_message, framed(Sender, Body), Context)
            )
         || {Sender, Body} <- [
                {{external, 0}, {proposal, {remove, 0}}},
                {new_member_proposal, add()},
                {new_member_commit, Commit},
                {{external, 0}, {application, ~"hi"}}
            ]
        ] ++
        [
            ?_assertError(
                badarg,
                fuin_framing:sign(
                    Suite,
                    Private,
                    public_message,
                    framed({member, 1}, {application, ~"hi"}),
                    Context
                )
            ),
            ?_assertError(
                badarg,
                fuin_framing:sign(
                    Suite,
                    Private,
                    public_message,
                    (framed({member, 1}, Commit))#{epoch := 4},
                    Context
                )
            ),
            ?_assertError(
                badarg,
                fuin_framing:sign(
                    Suite,
                    Private,
                    private_message,
                    (framed({member, 1}, Commit))#{group_id := ~"other"},
                    Context
                )
            ),
            ?_assertMatch(
                #{auth := #{confirmation_tag := undefined}},
                fuin_framing:sign(
                    Suite, Private, public_message, framed({member, 1}, Commit), Context
                )
            )
        ].

tag({commit, _}) -> ~"tag";
tag(_) -> undefined.

%% A member's signature covers the group context: a tag made for another
%% context does not make the signature fit it.
member_signs_context_test() ->
    Group = #group{context = Context, membership = Key, suite = Suite} = group(),
    Signed = signed(Group, public_message, framed({member, 1}, {proposal, {remove, 0}})),
    Moved = Context#{tree_hash := ~"other"},
    Message = fuin_framing:public(Suite, Key, Signed, Moved),
    ?assertEqual({error, signature}, checked(Group#group{context = Moved}, Message)).

wire_format_test() ->
    Group = #group{suite = Suite, membership = Key, context = Context} = group(),
    Content = framed({member, 1}, {proposal, {remove, 0}}),
    Public = signed(Group, public_message, Content),
    Private = signed(Group, private_message, Content),
    ?assertError(badarg, fuin_framing:public(Suite, Key, Private, Context)),
    ?assertError(badarg, private(Group, Public, 0)),
    Message = fuin_framing:public(Suite, Key, Private#{wire_format := public_message}, Context),
    ?assertEqual({error, signature}, checked(Group, Message)),
    {Encrypted, _} = private(Group, Public#{wire_format := private_message}, 0),
    ?assertEqual({error, signature}, opened(Group, Encrypted)).

%% Signed content made by hand does not get past the wrapping either.
unsigned_test_() ->
    #group{suite = Suite, membership = Key, context = Context} = group(),
    Auth = #{signature => ~"signature", confirmation_tag => undefined},
    [
        ?_assertError(
            badarg,
            fuin_framing:public(
                Suite,
                Key,
                #{wire_format => public_message, content => framed(Sender, Body), auth => Auth},
                Context
            )
        )
     || {Sender, Body} <- [
            {{member, 1}, {application, ~"hi"}},
            {{external, 0}, {proposal, {update, leaf()}}},
            {new_member_proposal, {proposal, {remove, 0}}}
        ]
    ] ++
        [
            ?_assertMatch(
                #{membership_tag := undefined},
                fuin_framing:public(
                    Suite,
                    Key,
                    #{
                        wire_format => public_message,
                        content => framed({external, 0}, {proposal, {remove, 0}}),
                        auth => Auth
                    },
                    Context
                )
            )
        ].

unconfirmed_test() ->
    Group =
        #group{suite = Suite, sig_private = Private, membership = Key, context = Context} =
        group(),
    [
        ?assertError(
            badarg,
            fuin_framing:public(
                Suite,
                Key,
                fuin_framing:sign(
                    Suite, Private, public_message, framed(Sender, commit()), Context
                ),
                Context
            )
        )
     || Sender <- [{member, 1}, new_member_commit]
    ],
    ?assertError(
        badarg,
        private(
            Group,
            fuin_framing:sign(
                Suite, Private, private_message, framed({member, 1}, commit()), Context
            ),
            0
        )
    ).

private(#group{suite = Suite, tree = Tree, sender_data = Secret}, Signed, Padding) ->
    fuin_framing:private(Suite, Tree, Secret, Signed, Padding).

sent(Group, Body) ->
    sent(Group, Body, 0).

sent(Group, Body, Padding) ->
    private(Group, signed(Group, private_message, framed({member, 1}, Body)), Padding).

opened(Group, Message) ->
    opened(Group, Group#group.tree, Message).

opened(
    #group{suite = Suite, sender_data = Secret, sig_public = Public, context = Context},
    Tree,
    Message
) ->
    maybe
        {ok, SenderData} ?= fuin_framing:open_sender(Suite, Secret, Message),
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
    Signed = signed(Group, private_message, framed({member, 1}, Body)),
    {Message, _} = private(Group, Signed, 0),
    ?assertMatch(
        #{
            group_id := ~"group",
            epoch := 3,
            content_type := Type,
            authenticated_data := ~"data"
        },
        Message
    ),
    ?assertMatch({ok, Signed, _}, opened(Group, Message)),
    ?assertMatch(#{auth := #{signature := <<_, _/binary>>}}, Signed).

generations_test() ->
    Group = #group{suite = Suite, sender_data = Secret, tree = Tree} = group(),
    {First, Tree1} = sent(Group, {application, ~"one"}),
    {Second, Tree2} = sent(Group#group{tree = Tree1}, {application, ~"two"}),
    {Handshake, _} = sent(Group#group{tree = Tree2}, {proposal, {remove, 0}}),
    ?assertMatch({ok, #{generation := 0}}, fuin_framing:open_sender(Suite, Secret, First)),
    ?assertMatch({ok, #{generation := 1}}, fuin_framing:open_sender(Suite, Secret, Second)),
    ?assertMatch({ok, #{generation := 0}}, fuin_framing:open_sender(Suite, Secret, Handshake)),
    {ok, #{content := #{content := {application, ~"two"}}}, Received1} =
        opened(Group, Tree, Second),
    {ok, #{content := #{content := {application, ~"one"}}}, Received2} =
        opened(Group, Received1, First),
    ?assertEqual({error, used}, opened(Group, Received2, First)),
    ?assertEqual({error, used}, opened(Group, Received2, Second)),
    ?assertMatch(
        {ok, #{content := #{content := {proposal, {remove, 0}}}}, _},
        opened(Group, Received2, Handshake)
    ).

%% The same tree gives the same key and nonce. The reuse guard keeps the
%% nonce that reaches the AEAD apart.
reuse_guard_test() ->
    Group = #group{suite = Suite, sender_data = Secret} = group(),
    {First, _} = sent(Group, {application, ~"same"}),
    {Second, _} = sent(Group, {application, ~"same"}),
    {ok, #{generation := 0, reuse_guard := Guard1}} =
        fuin_framing:open_sender(Suite, Secret, First),
    {ok, #{generation := 0, reuse_guard := Guard2}} =
        fuin_framing:open_sender(Suite, Secret, Second),
    ?assertNotEqual(Guard1, Guard2),
    ?assertNotEqual(maps:get(ciphertext, First), maps:get(ciphertext, Second)),
    ?assertMatch({ok, _, _}, opened(Group, First)),
    ?assertMatch({ok, _, _}, opened(Group, Second)).

padding_test() ->
    Group = group(),
    {Plain, _} = sent(Group, {application, ~"padded"}, 0),
    {Padded, _} = sent(Group, {application, ~"padded"}, 100),
    {Most, _} = sent(Group, {application, ~"padded"}, 65535),
    ?assertEqual(
        byte_size(maps:get(ciphertext, Plain)) + 100, byte_size(maps:get(ciphertext, Padded))
    ),
    ?assertEqual(
        byte_size(maps:get(ciphertext, Plain)) + 65535, byte_size(maps:get(ciphertext, Most))
    ),
    ?assertMatch(
        {ok, #{content := #{content := {application, ~"padded"}}}, _}, opened(Group, Padded)
    ),
    ?assertMatch({ok, _, _}, opened(Group, Most)).

tampered_test_() ->
    Group = #group{context = Context} = group(),
    {Message, _} = sent(Group, {application, ~"hello"}),
    #{ciphertext := Ciphertext, encrypted_sender_data := SenderData} = Message,
    Other = group(),
    [
        ?_assertMatch({ok, _, _}, opened(Group, Message)),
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
            {error, signature}, opened(Group#group{sig_public = Other#group.sig_public}, Message)
        ),
        ?_assertEqual(
            {error, signature},
            opened(Group#group{context = Context#{tree_hash := ~"other"}}, Message)
        ),
        ?_assertEqual({error, epoch}, opened(Group#group{context = Context#{epoch := 4}}, Message)),
        ?_assertEqual(
            {error, epoch}, opened(Group#group{context = Context#{group_id := ~"other"}}, Message)
        )
    ].

flip(Bin, Position) ->
    <<Before:Position/binary, Byte, After/binary>> = Bin,
    <<Before/binary, (Byte bxor 1), After/binary>>.

%% What only a member could make: content sealed under the right key and
%% nonce, and sender data sealed under the right sender data key.
sealed(#group{suite = Suite, tree = Tree}, #{reuse_guard := <<Guard:32>>}, Message, Plaintext) ->
    {ok, 0, Key, <<Head:32, Tail/binary>>, _} = fuin_secret_tree:next(Tree, 1, application),
    Message#{
        ciphertext := fuin_suite:seal(
            Suite,
            Key,
            <<(Head bxor Guard):32, Tail/binary>>,
            fuin_encode:content_aad(~"group", 3, application, ~"data"),
            Plaintext
        )
    }.

named(#group{suite = Suite, sender_data = Secret}, Message, Plaintext) ->
    {Key, Nonce} = fuin_key_schedule:sender_data(Suite, Secret, maps:get(ciphertext, Message)),
    Message#{
        encrypted_sender_data := fuin_suite:seal(
            Suite, Key, Nonce, fuin_encode:sender_data_aad(~"group", 3, application), Plaintext
        )
    }.

inside_test_() ->
    Group =
        #group{suite = Suite, sender_data = Secret, tree = Tree, sig_public = Public} = group(),
    Context = Group#group.context,
    Signed =
        #{auth := Auth} =
        signed(Group, private_message, framed({member, 1}, {application, ~"hello"})),
    {Message, _} = private(Group, Signed, 0),
    {ok, SenderData} = fuin_framing:open_sender(Suite, Secret, Message),
    Sender = fuin_encode:sender_data(SenderData),
    Plain = fuin_encode:private_content({application, ~"hello"}, Auth, 0),
    [
        ?_assertEqual(
            Result, fuin_framing:open_private(Suite, Tree, Message, Changed, Public, Context)
        )
     || {Result, Changed} <- [
            {{error, decrypt}, SenderData#{leaf := 0}},
            {{error, no_leaf}, SenderData#{leaf := 2}},
            {{error, decrypt}, SenderData#{generation := 1}},
            {{error, too_far}, SenderData#{generation := 1001}},
            {{error, decrypt}, SenderData#{reuse_guard := <<0, 0, 0, 0>>}}
        ]
    ] ++
        [
            ?_assertMatch(
                {ok, Signed, _},
                fuin_framing:open_private(Suite, Tree, Message, SenderData, Public, Context)
            ),
            ?_assertMatch(
                {ok, Signed, _},
                opened(Group, named(Group, sealed(Group, SenderData, Message, Plain), Sender))
            ),
            ?_assertMatch(
                {ok, Signed, _},
                opened(
                    Group,
                    named(Group, sealed(Group, SenderData, Message, <<Plain/binary, 0, 0>>), Sender)
                )
            ),
            ?_assertEqual(
                {error, malformed},
                opened(
                    Group,
                    named(Group, sealed(Group, SenderData, Message, <<Plain/binary, 0, 1>>), Sender)
                )
            ),
            ?_assertEqual(
                {error, malformed},
                opened(Group, named(Group, sealed(Group, SenderData, Message, <<>>), Sender))
            ),
            ?_assertEqual(
                {error, decrypt},
                opened(Group, named(Group, Message#{ciphertext := binary:copy(<<1>>, 15)}, Sender))
            ),
            ?_assertEqual(
                {ok, SenderData},
                fuin_framing:open_sender(
                    Suite,
                    Secret,
                    named(Group, Message#{ciphertext := binary:copy(<<1>>, 15)}, Sender)
                )
            ),
            ?_assertEqual(
                {error, malformed},
                fuin_framing:open_sender(Suite, Secret, named(Group, Message, <<1:32, 0:32, 0:24>>))
            ),
            ?_assertEqual(
                {error, malformed},
                fuin_framing:open_sender(Suite, Secret, named(Group, Message, <<1:32, 0:32, 0:40>>))
            )
        ].

outside_the_tree_test() ->
    Group = group(),
    Signed = signed(Group, private_message, framed({member, 2}, {proposal, {remove, 0}})),
    ?assertError(badarg, private(Group, Signed, 0)).

bare_test_() ->
    Group =
        #group{
            suite = Suite,
            tree = Tree,
            sender_data = Secret,
            membership = Key,
            sig_private = Private,
            context = Context
        } = group(),
    Content = framed({member, 1}, {application, ~"SECRET"}),
    Signed = signed(Group, private_message, Content),
    Proposal = framed({member, 1}, {proposal, {remove, 0}}),
    Public = signed(Group, public_message, Proposal),
    Tagged = fuin_framing:public(Suite, Key, Public, Context),
    {Message, _} = sent(Group, {application, ~"hello"}),
    {ok, SenderData} = fuin_framing:open_sender(Suite, Secret, Message),
    [
        ?_assertEqual(badarg, fuin_vectors:bare(fuin_framing, Function, Args))
     || {Function, Args} <- [
            {sign, [Suite, Private, private_message, maps:remove(epoch, Content), Context]},
            {sign, [Suite, Private, private_message, maps:remove(sender, Content), Context]},
            {sign, [Suite, Private, other_wire, Content, Context]},
            {sign, [Suite, not_a_key, private_message, Content, Context]},
            {sign, [Suite, Private, private_message, Content, #{}]},
            {sign, [#{}, Private, private_message, Content, Context]},
            {public, [Suite, Key, maps:remove(auth, Public), Context]},
            {public, [Suite, Key, Public#{content := maps:remove(sender, Proposal)}, Context]},
            {public, [Suite, not_a_key, Public, Context]},
            {public, [Suite, Key, Public, #{}]},
            {public, [Suite, Key, Public, Context#{epoch := 4}]},
            {check_public, [Suite, Key, ~"key", maps:remove(auth, Tagged), Context]},
            {check_public, [
                Suite, Key, ~"key", Tagged#{content := maps:remove(sender, Proposal)}, Context
            ]},
            {check_public, [
                Suite, Key, ~"key", Tagged#{content := maps:remove(epoch, Proposal)}, Context
            ]},
            {check_public, [Suite, not_a_key, ~"key", Tagged, Context]},
            {check_public, [Suite, Key, ~"key", Tagged, #{}]},
            {private, [Suite, Tree, Secret, Signed, -1]},
            {private, [Suite, Tree, Secret, Signed, 65536]},
            {private, [Suite, Tree, Secret, Signed, many]},
            {private, [Suite, Tree, Secret, maps:remove(auth, Signed), 0]},
            {private, [Suite, Tree, Secret, Signed#{auth := #{}}, 0]},
            {private, [Suite, Tree, not_a_secret, Signed, 0]},
            {private, [Suite, not_a_tree, Secret, Signed, 0]},
            {private, [#{}, Tree, Secret, Signed, 0]},
            {open_sender, [Suite, Secret, #{}]},
            {open_sender, [Suite, not_a_secret, Message]},
            {open_sender, [#{}, Secret, Message]},
            {open_private, [Suite, Tree, #{}, SenderData, ~"key", Context]},
            {open_private, [Suite, Tree, Message, #{}, ~"key", Context]},
            {open_private, [Suite, Tree, Message, SenderData, ~"key", #{}]},
            {open_private, [Suite, not_a_tree, Message, SenderData, ~"key", Context]},
            {open_private, [#{}, Tree, Message, SenderData, ~"key", Context]}
        ]
    ].
