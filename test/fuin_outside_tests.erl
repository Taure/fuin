-module(fuin_outside_tests).

-include_lib("eunit/include/eunit.hrl").

-define(SUITES, [1, 2, 3, 4, 5, 6, 7]).

%% An external sender proposes each thing it may, a member commits it by
%% reference and the others follow.
external_test_() ->
    [
        {timeout, 120,
            {integer_to_list(Id), fun() ->
                {ok, Suite} = fuin_suite:find(Id),
                {Signer, Groups0} = served(Suite, [~"a", ~"b", ~"c", ~"d"]),
                [A0 | _] = Groups0,
                ?assertMatch(
                    [#{credential := {basic, ~"ds"}}], fuin_group:external_senders(A0)
                ),
                GroupId = fuin_group:id(A0),
                Known = #{psks => #{~"id" => ~"a pre-shared key"}},

                Remove = fuin_outside:propose(Suite, Signer, GroupId, 1, 0, {remove, 3}),
                Groups1 = [_, _, _] = carried(Groups0, Remove, {external, 0}, Known),

                {KeyPackage, Private} = member(Suite, ~"e"),
                Add = fuin_outside:propose(Suite, Signer, GroupId, 2, 0, {add, KeyPackage}),
                {[A2 | _] = Groups2, Welcome} = welcomed(Groups1, Add, {external, 0}, Known),
                {welcome, Sealed} = wire(Welcome),
                {ok, E} = fuin_group:join(Sealed, KeyPackage, Private, #{}),
                ?assertEqual(
                    fuin_group:authenticator(A2), fuin_group:authenticator(E)
                ),

                Psk = fuin_outside:propose(Suite, Signer, GroupId, 3, 0, {psk, ~"id"}),
                Groups3 = [_, _, _] = carried(Groups2, Psk, {external, 0}, Known),

                Resumed = fuin_outside:propose(Suite, Signer, GroupId, 4, 0, {resumption, 3}),
                Groups4 = [_, _, _] = carried(Groups3, Resumed, {external, 0}, Known),

                Bare = fuin_outside:propose(Suite, Signer, GroupId, 5, 0, {extensions, []}),
                [A5, _, _] = carried(Groups4, Bare, {external, 0}, Known),
                ?assertEqual([], fuin_group:external_senders(A5)),
                ?assertEqual(6, fuin_group:epoch(A5)),
                Late = fuin_outside:propose(Suite, Signer, GroupId, 6, 0, {remove, 1}),
                ?assertEqual({error, sender}, fuin_group:handle(A5, wire(Late), #{}))
            end}}
     || Id <- ?SUITES
    ].

%% Someone outside asks to be added, and is taken only when the caller says.
ask_test_() ->
    [
        {timeout, 120,
            {integer_to_list(Id), fun() ->
                {ok, Suite} = fuin_suite:find(Id),
                [A, B] = grown(Suite, [~"a", ~"b"], #{}),
                {KeyPackage, Private} = member(Suite, ~"c"),
                Ask = wire(fuin_outside:ask(KeyPackage, Private, fuin_group:id(A), 1)),
                ?assertEqual({error, unsupported}, fuin_group:handle(A, Ask, #{})),
                ?assertEqual(
                    {error, unsupported}, fuin_group:handle(A, Ask, #{new_member => false})
                ),
                {ok, {proposal, new_member, Ref}, A1} =
                    fuin_group:handle(A, Ask, #{new_member => true}),
                ?assertEqual([{Ref, new_member, {add, KeyPackage}}], fuin_group:proposals(A1)),
                {ok, {proposal, new_member, Ref}, B1} =
                    fuin_group:handle(B, Ask, #{new_member => true}),
                {ok, #{commit := Commit, welcome := Welcome, dropped := []}, Staged} =
                    fuin_group:commit(A1, #{}),
                {ok, A2} = fuin_group:merge(Staged),
                {ok, {commit, 0}, B2} = fuin_group:handle(B1, wire(Commit), #{}),
                {welcome, Sealed} = wire(Welcome),
                {ok, C2} = fuin_group:join(Sealed, KeyPackage, Private, #{}),
                ?assertEqual(
                    [fuin_group:authenticator(A2), fuin_group:authenticator(A2)],
                    [fuin_group:authenticator(B2), fuin_group:authenticator(C2)]
                )
            end}}
     || Id <- ?SUITES
    ].

%% What is refused, and why.
refused_test_() ->
    {ok, Suite} = fuin_suite:find(1),
    {Signer, [A | _]} = served(Suite, [~"a", ~"b", ~"c"]),
    [Plain | _] = grown(Suite, [~"a", ~"b"], #{}),
    {_, Other} = fuin_suite:key_pair(Suite),
    GroupId = fuin_group:id(A),
    {KeyPackage, Private} = member(Suite, ~"d"),
    {Strange, _} = member(Suite, ~"e"),
    Proposal = fuin_outside:propose(Suite, Signer, GroupId, 1, 0, {remove, 1}),
    {public_message, Public} = Proposal,
    Ask = fuin_outside:ask(KeyPackage, Private, GroupId, 1),
    {public_message, #{content := Asked} = Asking} = Ask,
    Opts = #{new_member => true},
    [
        %% No list of external senders in the group, and a place past its end.
        ?_assertEqual({error, sender}, fuin_group:handle(Plain, wire(Proposal), #{})),
        ?_assertEqual(
            {error, sender},
            fuin_group:handle(
                A, wire(fuin_outside:propose(Suite, Signer, GroupId, 1, 1, {remove, 1})), #{}
            )
        ),
        ?_assertEqual(
            {error, sender},
            fuin_group:handle(
                A,
                wire(fuin_outside:propose(Suite, Signer, GroupId, 1, 16#FFFFFFFF, {remove, 1})),
                #{}
            )
        ),
        %% Another key than the one the group lists.
        ?_assertEqual(
            {error, signature},
            fuin_group:handle(
                A, wire(fuin_outside:propose(Suite, Other, GroupId, 1, 0, {remove, 1})), #{}
            )
        ),
        %% Another epoch, and another group.
        ?_assertEqual(
            {error, epoch},
            fuin_group:handle(
                A, wire(fuin_outside:propose(Suite, Signer, GroupId, 2, 0, {remove, 1})), #{}
            )
        ),
        ?_assertEqual(
            {error, epoch},
            fuin_group:handle(
                A, wire(fuin_outside:propose(Suite, Signer, ~"other", 1, 0, {remove, 1})), #{}
            )
        ),
        %% A membership tag, which someone outside cannot have.
        ?_assertEqual(
            {error, membership_tag},
            fuin_group:handle(A, {public_message, Public#{membership_tag := ~"a tag"}}, #{})
        ),
        ?_assertEqual(
            {error, membership_tag},
            fuin_group:handle(A, {public_message, Asking#{membership_tag := ~"a tag"}}, Opts)
        ),
        %% Changed after it was signed.
        ?_assertEqual(
            {error, signature},
            fuin_group:handle(
                A,
                {public_message, Public#{
                    content := (maps:get(content, Public))#{content := {proposal, {remove, 2}}}
                }},
                #{}
            )
        ),
        %% Someone who asks may only ask for itself, and with its own key.
        ?_assertEqual(
            {error, signature},
            fuin_group:handle(
                A,
                {public_message, Asking#{content := Asked#{content := {proposal, {add, Strange}}}}},
                Opts
            )
        ),
        ?_assertEqual(
            {error, sender},
            fuin_group:handle(
                A,
                {public_message, Asking#{content := Asked#{content := {proposal, {remove, 1}}}}},
                Opts
            )
        ),
        ?_assertEqual(
            {error, epoch},
            fuin_group:handle(A, wire(fuin_outside:ask(KeyPackage, Private, GroupId, 2)), Opts)
        ),
        %% A key package of another suite: one with keys of another kind, and
        %% one whose keys could be this suite's.
        ?_assertEqual({error, signature_key}, fuin_group:handle(A, wire(asked(2, GroupId)), Opts)),
        ?_assertEqual({error, cipher_suite}, fuin_group:handle(A, wire(asked(3, GroupId)), Opts))
    ].

asked(Id, GroupId) ->
    {ok, Suite} = fuin_suite:find(Id),
    {KeyPackage, Private} = member(Suite, ~"f"),
    fuin_outside:ask(KeyPackage, Private, GroupId, 1).

%% What a sender outside may not send does not reach the list: an Update, an
%% ExternalInit, a commit.
kinds_test_() ->
    {ok, Suite} = fuin_suite:find(1),
    {Signer, [A | _]} = served(Suite, [~"a", ~"b"]),
    {_, Leaf} = hd(fuin_group:members(A)),
    [
        ?_assertEqual({error, sender}, fuin_group:handle(A, forged(Suite, Signer, A, Content), #{}))
     || Content <- [
            {proposal, {update, Leaf}},
            {proposal, {external_init, ~"kem output"}},
            {commit, #{proposals => [], path => undefined}}
        ]
    ].

%% A ReInit from outside waits like any other and is not committed: a commit
%% made here leaves it out.
reinit_test() ->
    {ok, Suite} = fuin_suite:find(1),
    {Signer, [A, B]} = served(Suite, [~"a", ~"b"]),
    ReInit =
        {proposal,
            {reinit, #{
                group_id => ~"next", version => 1, cipher_suite => 1, extensions => []
            }}},
    Message = forged(Suite, Signer, A, ReInit),
    {ok, {proposal, {external, 0}, Ref}, A1} = fuin_group:handle(A, Message, #{}),
    {ok, {proposal, {external, 0}, Ref}, _} = fuin_group:handle(B, Message, #{}),
    ?assertMatch({ok, #{dropped := [Ref]}, _}, fuin_group:commit(A1, #{})).

%% The list of external senders is read when a group is made and when it is
%% proposed, and a body that does not read is refused.
extension_test_() ->
    {ok, Suite} = fuin_suite:find(1),
    {KeyPackage, Private} = member(Suite, ~"a"),
    {Public, _} = fuin_suite:key_pair(Suite),
    First = #{signature_key => Public, credential => {basic, ~"ds"}},
    Senders = [First, #{signature_key => ~"key", credential => {x509, [~"first", ~"second"]}}],
    Data = fuin_encode:external_senders(Senders),
    [Plain | _] = grown(Suite, [~"a", ~"b"], #{}),
    [
        ?_assertEqual({ok, Senders}, fuin_decode:external_senders(Data)),
        ?_assertEqual({ok, First}, fuin_decode:external_sender(fuin_encode:external_sender(First))),
        ?_assertEqual({error, malformed}, fuin_decode:external_senders(<<1, 0>>)),
        ?_assertEqual({error, malformed}, fuin_decode:external_sender(<<>>)),
        ?_assertEqual({ok, []}, fuin_decode:external_senders(fuin_encode:external_senders([]))),
        ?_assertEqual({error, malformed}, fuin_decode:external_senders(<<Data/binary, 0>>)),
        ?_assertEqual({error, malformed}, fuin_decode:external_senders(<<>>)),
        ?_assertEqual(
            {error, malformed},
            fuin_decode:external_senders(binary:part(Data, 0, byte_size(Data) - 1))
        ),
        ?_assertMatch(
            {ok, _},
            fuin_group:create(Suite, ~"group", KeyPackage, Private, #{extensions => [{5, Data}]})
        ),
        ?_assertEqual(
            {error, extensions},
            fuin_group:create(Suite, ~"group", KeyPackage, Private, #{
                extensions => [{5, ~"no list"}]
            })
        ),
        ?_assertEqual(
            {error, extensions},
            fuin_group:create(Suite, ~"group", KeyPackage, Private, #{
                extensions => [{5, Data}, {5, Data}]
            })
        ),
        ?_assertEqual(
            {error, extensions}, fuin_group:propose(Plain, {extensions, [{5, ~"no list"}]}, #{})
        ),
        ?_assertMatch({ok, _, _}, fuin_group:propose(Plain, {extensions, [{5, Data}]}, #{})),
        ?_assertEqual([], fuin_group:external_senders(Plain)),
        ?_assertError(badarg, apply(fuin_group, external_senders, [not_a_group]))
    ].

%% A key in the list that is not one of the suite is found when it is used.
miscoded_test() ->
    {ok, Suite} = fuin_suite:find(2),
    {_, Signer} = fuin_suite:key_pair(Suite),
    Senders = [#{signature_key => ~"not a point", credential => {basic, ~"ds"}}],
    [A | _] = grown(Suite, [~"a", ~"b"], #{
        extensions => [{5, fuin_encode:external_senders(Senders)}]
    }),
    Message = fuin_outside:propose(Suite, Signer, fuin_group:id(A), 1, 0, {remove, 1}),
    ?assertEqual({error, signature_key}, fuin_group:handle(A, wire(Message), #{})).

%% What the functions for a sender outside take.
badarg_test_() ->
    {ok, Suite} = fuin_suite:find(1),
    {_, Signer} = fuin_suite:key_pair(Suite),
    {KeyPackage, Private} = member(Suite, ~"a"),
    [
        ?_assertError(badarg, apply(fuin_outside, Function, Args))
     || {Function, Args} <- [
            {propose, [Suite, Signer, ~"group", 1, 0, update]},
            {propose, [Suite, Signer, ~"group", 1, 0, {remove, -1}]},
            {propose, [Suite, Signer, ~"group", 1, 1 bsl 32, {remove, 1}]},
            {propose, [Suite, Signer, ~"group", -1, 0, {remove, 1}]},
            {propose, [Suite, Signer, group, 1, 0, {remove, 1}]},
            {propose, [Suite, not_a_key, ~"group", 1, 0, {remove, 1}]},
            {propose, [not_a_suite, Signer, ~"group", 1, 0, {remove, 1}]},
            {propose, [Suite, Signer, ~"group", 1, 0, {psk, not_an_id}]},
            {ask, [KeyPackage, Private, group, 1]},
            {ask, [KeyPackage, not_private, ~"group", 1]},
            {ask, [not_a_key_package, Private, ~"group", 1]},
            {ask, [KeyPackage, Private, ~"group", 1 bsl 64]}
        ]
    ] ++
        [
            ?_assertError(
                badarg,
                apply(fuin_group, handle, [
                    hd(grown(Suite, [~"a", ~"b"], #{})),
                    wire(fuin_outside:ask(KeyPackage, Private, ~"group", 1)),
                    #{new_member => yes}
                ])
            )
        ].

%% A key package that no commit could take does not wait. One whose
%% credential does not fit the members waits, and a commit leaves it out.
unfit_test() ->
    {ok, Suite} = fuin_suite:find(1),
    [A | _] = grown(Suite, [~"a", ~"b"], #{}),
    {Certified, CertifiedPrivate} = fuin_key_package:new(
        Suite,
        fuin_suite:key_pair(Suite),
        {x509, [~"certificate"]},
        {0, 1 bsl 40},
        #{credentials => [x509]}
    ),
    Ask = wire(fuin_outside:ask(Certified, CertifiedPrivate, fuin_group:id(A), 1)),
    ?assertEqual({error, credential}, fuin_group:propose(A, {add, Certified}, #{})),
    {ok, {proposal, new_member, Ref}, A1} = fuin_group:handle(A, Ask, #{new_member => true}),
    ?assertMatch({ok, #{dropped := [Ref], welcome := undefined}, _}, fuin_group:commit(A1, #{})),
    {Old, OldPrivate} = fuin_key_package:new(Suite, fuin_suite:key_pair(Suite), ~"c", {0, 1}),
    Late = wire(fuin_outside:ask(Old, OldPrivate, fuin_group:id(A), 1)),
    ?assertEqual({error, lifetime}, fuin_group:handle(A, Late, #{new_member => true, now => 2})),
    ?assertMatch({ok, _, _}, fuin_group:handle(A, Late, #{new_member => true})).

%% What comes from outside waits with the rest, up to the limit of the
%% group, and the same message again is the same proposal.
limit_test() ->
    {ok, Suite} = fuin_suite:find(1),
    {Public, Signer} = fuin_suite:key_pair(Suite),
    Senders = [#{signature_key => Public, credential => {basic, ~"ds"}}],
    {KeyPackage, Private} = member(Suite, ~"a"),
    {ok, A} = fuin_group:create(Suite, ~"group", KeyPackage, Private, #{
        extensions => [{5, fuin_encode:external_senders(Senders)}], max_proposals => 2
    }),
    [First, Second, Third] = [
        wire(fuin_outside:propose(Suite, Signer, ~"group", 0, 0, {psk, Id}))
     || Id <- [~"one", ~"two", ~"three"]
    ],
    {ok, {proposal, {external, 0}, Ref}, A1} = fuin_group:handle(A, First, #{}),
    {ok, {proposal, {external, 0}, Ref}, A1} = fuin_group:handle(A1, First, #{}),
    {ok, _, A2} = fuin_group:handle(A1, Second, #{}),
    ?assertEqual({error, too_many}, fuin_group:handle(A2, Third, #{})).

%% A credential that no leaf may hold is not one for an external sender.
credential_test_() ->
    {ok, Suite} = fuin_suite:find(1),
    {KeyPackage, Private} = member(Suite, ~"a"),
    [
        ?_assertEqual(
            {error, extensions},
            fuin_group:create(Suite, ~"group", KeyPackage, Private, #{
                extensions => [
                    {5,
                        fuin_encode:external_senders([
                            #{signature_key => ~"key", credential => {x509, Chain}}
                        ])}
                ]
            })
        )
     || Chain <- [[], [<<>>], [~"certificate" || _ <- lists:seq(1, 17)]]
    ].

%% Groups made here.

member(Suite, Name) ->
    fuin_key_package:new(Suite, fuin_suite:key_pair(Suite), Name, {0, 1 bsl 40}).

%% A group that lists one external sender, and that sender's private key.
served(Suite, Names) ->
    {Public, Private} = fuin_suite:key_pair(Suite),
    Senders = [#{signature_key => Public, credential => {basic, ~"ds"}}],
    {Private, grown(Suite, Names, #{extensions => [{5, fuin_encode:external_senders(Senders)}]})}.

%% A group of those names, each one's own view of it, the first one's first.
grown(Suite, Names, Opts) ->
    [{KeyPackage, Private} | Others] = [member(Suite, Name) || Name <- Names],
    {ok, Alone} = fuin_group:create(Suite, ~"group", KeyPackage, Private, Opts),
    {ok, #{welcome := Welcome}, Staged} = fuin_group:commit(Alone, #{
        proposals => [{add, Each} || {Each, _} <- Others]
    }),
    {ok, First} = fuin_group:merge(Staged),
    {welcome, Sealed} = wire(Welcome),
    [
        First
        | [
            begin
                {ok, Group} = fuin_group:join(Sealed, Theirs, TheirPrivate, #{}),
                Group
            end
         || {Theirs, TheirPrivate} <- Others
        ]
    ].

%% Everyone takes a proposal from outside, the first one commits what waits
%% and those who stay follow.
carried(Groups, Message, Sender, Opts) ->
    {Next, _} = welcomed(Groups, Message, Sender, Opts),
    Next.

-spec welcomed([fuin_group:t()], fuin_wire:message(), fuin_group:proposer(), dynamic()) ->
    {[fuin_group:t()], fuin_wire:message() | undefined}.
welcomed(Groups, Message, Sender, Opts) ->
    Taken = [
        begin
            {ok, {proposal, Sender, _}, Next} = fuin_group:handle(Group, wire(Message), Opts),
            ?assertMatch([{_, Sender, _}], fuin_group:proposals(Next)),
            Next
        end
     || Group <- Groups
    ],
    [Committer | Others] = Taken,
    {ok, #{commit := Commit, welcome := Welcome, dropped := []}, Staged} =
        fuin_group:commit(Committer, Opts),
    {ok, Mine} = fuin_group:merge(Staged),
    %% Those the commit removed are gone, and no one else may be.
    Results = [fuin_group:handle(Group, wire(Commit), Opts) || Group <- Others],
    ?assertEqual([], [Reason || {error, Reason} <- Results]),
    Followed = [Next || {ok, {commit, _}, Next} <- Results],
    [
        ?assertEqual(fuin_group:authenticator(Mine), fuin_group:authenticator(Each))
     || Each <- Followed
    ],
    {[Mine | Followed], Welcome}.

wire(Message) ->
    {ok, Decoded} = fuin_decode:message(fuin_encode:message(Message)),
    Decoded.

%% Content signed by the external sender of a group, whatever it is. The
%% signature of a sender outside covers no group context.
forged(Suite, Signer, Group, Content) ->
    Framed = #{
        group_id => fuin_group:id(Group),
        epoch => fuin_group:epoch(Group),
        sender => {external, 0},
        authenticated_data => <<>>,
        content => Content
    },
    Context = #{
        version => 1,
        cipher_suite => maps:get(id, Suite),
        group_id => fuin_group:id(Group),
        epoch => fuin_group:epoch(Group),
        tree_hash => <<>>,
        confirmed_transcript_hash => <<>>,
        extensions => []
    },
    Signature = fuin_crypto:sign_with_label(
        Suite, Signer, ~"FramedContentTBS", fuin_encode:content_tbs(public_message, Framed, Context)
    ),
    Tag =
        case Content of
            {commit, _} -> ~"tag";
            _ -> undefined
        end,
    wire(
        {public_message, #{
            content => Framed,
            auth => #{signature => Signature, confirmation_tag => Tag},
            membership_tag => undefined
        }}
    ).
