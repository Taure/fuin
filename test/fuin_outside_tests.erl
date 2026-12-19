-module(fuin_outside_tests).

-include_lib("eunit/include/eunit.hrl").

%% What a sender outside makes is what a member takes. What the group does
%% with it after that is in `fuin_group_tests`.
propose_test_() ->
    [{integer_to_list(Id), ?_test(propose(Id))} || Id <- lists:seq(1, 7)].

propose(Id) ->
    {ok, Suite} = fuin_suite:find(Id),
    {Public, Signer} = fuin_suite:key_pair(Suite),
    {_, Stranger} = fuin_suite:key_pair(Suite),
    Senders = [
        #{signature_key => ~"another", credential => {basic, ~"first"}},
        #{signature_key => Public, credential => {basic, ~"second"}}
    ],
    Extensions = [{5, fuin_encode:external_senders(Senders)}],
    {KeyPackage, Private} = member(Suite, ~"a"),
    {ok, Group} = fuin_group:create(Suite, ~"group", KeyPackage, Private, #{
        extensions => Extensions
    }),
    {Joiner, _} = member(Suite, ~"b"),
    [
        begin
            Message = fuin_outside:propose(Suite, Signer, ~"group", 0, 1, Spec),
            {public_message, #{
                content := #{
                    group_id := ~"group",
                    epoch := 0,
                    sender := {external, 1},
                    authenticated_data := <<>>,
                    content := {proposal, Sent}
                },
                membership_tag := undefined
            }} = Message,
            ?assert(fits(fuin_suite:nh(Suite), Spec, Sent)),
            {ok, {proposal, {external, 1}, Ref}, Next} = fuin_group:handle(
                Group, wire(Message), #{}
            ),
            ?assertEqual([{Ref, {external, 1}, Sent}], fuin_group:proposals(Next))
        end
     || Spec <- [
            {add, Joiner},
            {remove, 0},
            {psk, ~"id"},
            {resumption, 0},
            {extensions, Extensions}
        ]
    ],
    %% Another key, another place in the list, another group or another epoch
    %% is not this sender in this group now.
    [
        ?assertEqual({error, Reason}, fuin_group:handle(Group, wire(Message), #{}))
     || {Reason, Message} <- [
            {signature, fuin_outside:propose(Suite, Stranger, ~"group", 0, 1, {remove, 0})},
            {sender, fuin_outside:propose(Suite, Signer, ~"group", 0, 2, {remove, 0})},
            {epoch, fuin_outside:propose(Suite, Signer, ~"other", 0, 1, {remove, 0})},
            {epoch, fuin_outside:propose(Suite, Signer, ~"group", 1, 1, {remove, 0})}
        ]
    ],
    %% Two of one proposal are two: the nonce of a PSK is drawn each time.
    ?assertNotEqual(
        fuin_outside:propose(Suite, Signer, ~"group", 0, 1, {psk, ~"id"}),
        fuin_outside:propose(Suite, Signer, ~"group", 0, 1, {psk, ~"id"})
    ).

%% What goes out for what was asked for. A PSK gets a nonce as long as the
%% hash of the suite.
fits(_, {add, KeyPackage}, {add, KeyPackage}) ->
    true;
fits(_, {remove, Leaf}, {remove, Leaf}) ->
    true;
fits(Nh, {psk, Id}, {psk, {external, Id, Nonce}}) ->
    byte_size(Nonce) =:= Nh;
fits(Nh, {resumption, Epoch}, {psk, {resumption, application, ~"group", Epoch, Nonce}}) ->
    byte_size(Nonce) =:= Nh;
fits(_, {extensions, Extensions}, {group_context_extensions, Extensions}) ->
    true;
fits(_, _, _) ->
    false.

ask_test_() ->
    [{integer_to_list(Id), ?_test(ask(Id))} || Id <- lists:seq(1, 7)].

ask(Id) ->
    {ok, Suite} = fuin_suite:find(Id),
    {KeyPackage, Private} = member(Suite, ~"a"),
    {ok, Group} = fuin_group:create(Suite, ~"group", KeyPackage, Private, #{}),
    {Joiner, JoinerPrivate} = member(Suite, ~"b"),
    Message = fuin_outside:ask(Joiner, JoinerPrivate, ~"group", 0),
    {public_message, #{
        content := #{
            group_id := ~"group",
            epoch := 0,
            sender := new_member_proposal,
            authenticated_data := <<>>,
            content := {proposal, {add, Joiner}}
        },
        membership_tag := undefined
    }} = Message,
    Opts = #{new_member => true},
    {ok, {proposal, new_member, Ref}, Next} = fuin_group:handle(Group, wire(Message), Opts),
    ?assertEqual([{Ref, new_member, {add, Joiner}}], fuin_group:proposals(Next)),
    %% Signed with the key of another, it is not from the one it adds.
    {_, StrangerPrivate} = member(Suite, ~"c"),
    Forged = fuin_outside:ask(Joiner, StrangerPrivate, ~"group", 0),
    ?assertEqual({error, signature}, fuin_group:handle(Group, wire(Forged), Opts)),
    [
        ?assertEqual({error, Reason}, fuin_group:handle(Group, wire(Other), Opts))
     || {Reason, Other} <- [
            {epoch, fuin_outside:ask(Joiner, JoinerPrivate, ~"other", 0)},
            {epoch, fuin_outside:ask(Joiner, JoinerPrivate, ~"group", 1)}
        ]
    ].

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
    ].

member(Suite, Name) ->
    fuin_key_package:new(Suite, fuin_suite:key_pair(Suite), Name, {0, 1 bsl 40}).

wire(Message) ->
    {ok, Decoded} = fuin_decode:message(fuin_encode:message(Message)),
    Decoded.
