-module(fuin_guide_tests).

-include_lib("eunit/include/eunit.hrl").

%% The code of the guides, run, with the names the guides use. A change here
%% is a change there.

start_test() ->
    {ok, Suite} = fuin_suite:find(1),
    Forever = {0, 16#FFFFFFFFFFFFFFFF},
    {AliceKp, AlicePriv} =
        fuin_key_package:new(Suite, fuin_suite:key_pair(Suite), ~"alice", Forever),
    {BobKp, BobPriv} =
        fuin_key_package:new(Suite, fuin_suite:key_pair(Suite), ~"bob", Forever),

    Published = fuin_encode:message({key_package, BobKp}),
    {ok, {key_package, BobKp}} = fuin_decode:message(Published),

    {ok, Alice0} = fuin_group:create(Suite, ~"a group id", AliceKp, AlicePriv, #{}),
    {ok, #{welcome := {welcome, Welcome}}, Waiting} =
        fuin_group:commit(Alice0, #{proposals => [{add, BobKp}]}),
    {ok, Alice1} = fuin_group:merge(Waiting),
    {ok, Bob1} = fuin_group:join(Welcome, BobKp, BobPriv, #{}),

    {ok, Message, Alice2} = fuin_group:seal(Alice1, ~"hello", #{}),
    Sent = fuin_encode:message(Message),
    {ok, Received} = fuin_decode:message(Sent),
    {ok, {application, 0, ~"hello"}, Bob2} = fuin_group:handle(Bob1, Received, #{}),

    ~"a group id" = fuin_group:id(Bob2),
    1 = fuin_group:epoch(Bob2),
    1 = fuin_group:me(Bob2),
    [{0, #{credential := {basic, ~"alice"}}}, {1, #{credential := {basic, ~"bob"}}}] =
        fuin_group:members(Bob2),
    ?assertEqual(fuin_group:authenticator(Alice2), fuin_group:authenticator(Bob2)),
    Key = fuin_group:export(Alice2, ~"media", ~"call 7", 32),
    Key = fuin_group:export(Bob2, ~"media", ~"call 7", 32),

    ?assertEqual(Bob2, binary_to_term(term_to_binary(Bob2))),
    ?assertEqual({refused, used, Bob2}, take(Bob2, Received)),
    ?assertEqual({refused, own, Alice2}, take(Alice2, Received)),
    {deliver, 0, ~"hello", _} = take(Bob1, Received).

take(Group, Message) ->
    case fuin_group:handle(Group, Message, #{}) of
        {ok, {application, Sender, Data}, Next} -> {deliver, Sender, Data, Next};
        {ok, Event, Next} -> {changed, Event, Next};
        {error, Reason} -> {refused, Reason, Group}
    end.

changes_test() ->
    {Suite, Alice0, Bob0, Carol0} = three(),
    Forever = {0, 16#FFFFFFFFFFFFFFFF},

    {ok, Proposal, Bob1} = fuin_group:propose(Bob0, {remove, 2}, #{}),
    {ok, {proposal, 1, Ref}, Alice1} = fuin_group:handle(Alice0, Proposal, #{}),
    {ok, {proposal, 1, Ref}, Carol1} = fuin_group:handle(Carol0, Proposal, #{}),
    [{Ref, 1, {remove, 2}}] = fuin_group:proposals(Alice1),
    {changed, {proposal, 1, Ref}, _} = take(Alice0, Proposal),

    {ok, #{commit := Commit, welcome := undefined, dropped := []}, Waiting} =
        fuin_group:commit(Alice1, #{}),
    {error, staged} = fuin_group:commit(Waiting, #{}),
    {error, nothing} = fuin_group:merge(fuin_group:discard(Waiting)),
    {ok, Alice2} = fuin_group:merge(Waiting),
    {ok, {commit, 0}, Bob2} = fuin_group:handle(Bob1, Commit, #{}),
    {error, epoch} = fuin_group:handle(Bob2, Commit, #{}),

    {ok, {removed, 0}, Carol2} = fuin_group:handle(Carol1, Commit, #{}),
    ?assertEqual(fuin_group:epoch(Carol1), fuin_group:epoch(Carol2)),

    {ok, Update, Bob3} = fuin_group:propose(Bob2, update, #{}),
    {ok, {proposal, 1, _}, Alice3} = fuin_group:handle(Alice2, Update, #{}),
    {ok, #{commit := Commit2}, Waiting2} = fuin_group:commit(Alice3, #{}),
    {ok, Alice4} = fuin_group:merge(Waiting2),
    {ok, {commit, 0}, Bob4} = fuin_group:handle(Bob3, Commit2, #{}),

    Psks = #{~"psk id" => crypto:strong_rand_bytes(32)},
    {ok, #{commit := Commit3}, Waiting3} =
        fuin_group:commit(Alice4, #{proposals => [{psk, ~"psk id"}], psks => Psks}),
    {ok, Alice5} = fuin_group:merge(Waiting3),
    {error, psk} = fuin_group:handle(Bob4, Commit3, #{}),
    {ok, {commit, 0}, Bob5} = fuin_group:handle(Bob4, Commit3, #{psks => Psks}),
    ?assertEqual(fuin_group:authenticator(Alice5), fuin_group:authenticator(Bob5)),

    {DaveKp, DavePriv} =
        fuin_key_package:new(Suite, fuin_suite:key_pair(Suite), ~"dave", Forever),
    {ok, #{welcome := {welcome, Welcome}}, Waiting4} =
        fuin_group:commit(Alice5, #{proposals => [{add, DaveKp}], ratchet_tree => false}),
    {ok, Alice6} = fuin_group:merge(Waiting4),
    {error, no_tree} = fuin_group:join(Welcome, DaveKp, DavePriv, #{}),
    {ok, Dave} = fuin_group:join(Welcome, DaveKp, DavePriv, #{tree => fuin_group:tree(Alice6)}),
    ?assertEqual(2, fuin_group:me(Dave)).

%% A commit only for a new key leaves out what waits.
leave_test() ->
    {_, Alice0, Bob0, _} = three(),
    {ok, Proposal, _} = fuin_group:propose(Bob0, {remove, 2}, #{}),
    {ok, {proposal, 1, Ref}, Alice1} = fuin_group:handle(Alice0, Proposal, #{}),
    Waits = [Each || {Each, _, _} <- fuin_group:proposals(Alice1)],
    {ok, #{dropped := [Ref]}, Waiting} = fuin_group:commit(Alice1, #{leave => Waits}),
    {ok, Alice2} = fuin_group:merge(Waiting),
    [{0, _}, {1, _}, {2, _}] = fuin_group:members(Alice2).

%% One who was removed opens what is late in its epoch and nothing after.
late_test() ->
    {_, Alice0, Bob0, Carol0} = three(),
    {ok, Late, _} = fuin_group:seal(Bob0, ~"late", #{}),
    {ok, #{commit := Commit}, Waiting} =
        fuin_group:commit(Alice0, #{proposals => [{remove, 2}]}),
    {ok, Alice1} = fuin_group:merge(Waiting),
    {ok, {removed, 0}, Carol1} = fuin_group:handle(Carol0, Commit, #{}),
    {ok, {application, 1, ~"late"}, _} = fuin_group:handle(Carol1, Late, #{}),
    {ok, After, _} = fuin_group:seal(Alice1, ~"after", #{}),
    {error, epoch} = fuin_group:handle(Carol1, After, #{}).

%% A proposal as a PublicMessage is taken again, under the same reference.
twice_test() ->
    {_, Alice0, Bob0, _} = three(),
    {ok, Proposal, _} = fuin_group:propose(Bob0, {remove, 2}, #{wire => public_message}),
    {ok, {proposal, 1, Ref}, Alice1} = fuin_group:handle(Alice0, Proposal, #{}),
    {ok, {proposal, 1, Ref}, Alice2} = fuin_group:handle(Alice1, Proposal, #{}),
    [{Ref, 1, {remove, 2}}] = fuin_group:proposals(Alice2).

time_test() ->
    {ok, Suite} = fuin_suite:find(1),
    {AliceKp, AlicePriv} = fuin_key_package:new(
        Suite, fuin_suite:key_pair(Suite), ~"alice", {0, 16#FFFFFFFFFFFFFFFF}
    ),
    {ok, Alice} = fuin_group:create(Suite, ~"g", AliceKp, AlicePriv, #{}),
    Now = erlang:system_time(second),
    {Old, _} = fuin_key_package:new(
        Suite, fuin_suite:key_pair(Suite), ~"bob", {Now - 7200, Now - 3600}
    ),
    {error, lifetime} =
        fuin_group:commit(Alice, #{proposals => [{add, Old}], now => Now}),
    {ok, _, _} = fuin_group:commit(Alice, #{proposals => [{add, Old}]}).

outside_test() ->
    {Suite, Alice0, Bob0, _} = three(),
    Forever = {0, 16#FFFFFFFFFFFFFFFF},
    {DaveKp, DavePriv} =
        fuin_key_package:new(Suite, fuin_suite:key_pair(Suite), ~"dave", Forever),
    BobPair2 = fuin_suite:key_pair(Suite),
    {BobKp2, BobPriv2} = fuin_key_package:new(Suite, BobPair2, ~"bob", Forever),

    {group_info, GroupInfo} = fuin_group:group_info(Alice0, #{}),
    {ok, Commit, Dave0} = fuin_group:enter(GroupInfo, DaveKp, DavePriv, #{}),

    {error, unsupported} = fuin_group:handle(Alice0, Commit, #{}),
    {ok, #{credential := {basic, ~"dave"}}, undefined} = fuin_group:entering(Commit),
    {ok, {entered, 3, undefined}, Alice1} =
        fuin_group:handle(Alice0, Commit, #{external => join}),
    {ok, {entered, 3, undefined}, Bob1} =
        fuin_group:handle(Bob0, Commit, #{external => join}),
    ?assertEqual(fuin_group:authenticator(Dave0), fuin_group:authenticator(Bob1)),

    {group_info, GroupInfo2} = fuin_group:group_info(Alice1, #{}),
    {ok, Commit2, Bob2} =
        fuin_group:enter(GroupInfo2, BobKp2, BobPriv2, #{proposals => [{remove, 1}]}),

    {BobPublic2, _} = BobPair2,
    Directory = #{~"bob" => BobPublic2},
    {ok, #{credential := {basic, Name} = Credential, signature_key := Key}, 1} =
        fuin_group:entering(Commit2),
    {1, #{credential := Credential}} = lists:keyfind(1, 1, fuin_group:members(Alice1)),
    #{Name := Key} = Directory,
    {error, unsupported} = fuin_group:handle(Alice1, Commit2, #{external => join}),
    {ok, {entered, 1, 1}, Alice2} =
        fuin_group:handle(Alice1, Commit2, #{external => {replace, 1}}),
    ?assertEqual(fuin_group:authenticator(Bob2), fuin_group:authenticator(Alice2)).

proposed_test() ->
    {Suite, Alice0, Bob0, _} = three(),
    Forever = {0, 16#FFFFFFFFFFFFFFFF},

    {ServicePublic, ServicePrivate} = fuin_suite:key_pair(Suite),
    Senders = [#{signature_key => ServicePublic, credential => {basic, ~"service"}}],
    Listed = [{5, fuin_encode:external_senders(Senders)}],
    {ok, #{commit := Commit3}, Waiting5} =
        fuin_group:commit(Alice0, #{proposals => [{extensions, Listed}]}),
    {ok, Alice7} = fuin_group:merge(Waiting5),
    {ok, {commit, 0}, Bob7} = fuin_group:handle(Bob0, Commit3, #{}),
    Senders = fuin_group:external_senders(Bob7),

    Remove = fuin_outside:propose(
        Suite, ServicePrivate, fuin_group:id(Alice7), fuin_group:epoch(Alice7), 0, {remove, 2}
    ),
    {ok, {proposal, {external, 0}, Ref2}, Alice8} = fuin_group:handle(Alice7, Remove, #{}),
    [{Ref2, {external, 0}, {remove, 2}}] = fuin_group:proposals(Alice8),
    {ok, #{commit := Commit4, dropped := []}, _} = fuin_group:commit(Alice8, #{}),
    {ok, {proposal, {external, 0}, Ref2}, Bob8} = fuin_group:handle(Bob7, Remove, #{}),
    {ok, {commit, 0}, Bob9} = fuin_group:handle(Bob8, Commit4, #{}),
    ?assertEqual([0, 1], [Leaf || {Leaf, _} <- fuin_group:members(Bob9)]),

    ErinPair = fuin_suite:key_pair(Suite),
    {ErinKp, ErinPriv} = fuin_key_package:new(Suite, ErinPair, ~"erin", Forever),
    Ask = fuin_outside:ask(ErinKp, ErinPriv, fuin_group:id(Alice7), fuin_group:epoch(Alice7)),
    {error, unsupported} = fuin_group:handle(Alice7, Ask, #{}),
    {ok, {proposal, new_member, Ref3}, Alice9} =
        fuin_group:handle(Alice7, Ask, #{new_member => true}),
    [{Ref3, new_member, {add, ErinKp}}] = fuin_group:proposals(Alice9),
    {ok, #{welcome := {welcome, Welcome}}, Waiting6} = fuin_group:commit(Alice9, #{}),
    {ok, Alice10} = fuin_group:merge(Waiting6),
    {ok, Erin} = fuin_group:join(Welcome, ErinKp, ErinPriv, #{}),
    ?assertEqual(fuin_group:authenticator(Alice10), fuin_group:authenticator(Erin)).

three() ->
    {ok, Suite} = fuin_suite:find(1),
    Forever = {0, 16#FFFFFFFFFFFFFFFF},
    [{AliceKp, AlicePriv}, {BobKp, BobPriv}, {CarolKp, CarolPriv}] = [
        fuin_key_package:new(Suite, fuin_suite:key_pair(Suite), Name, Forever)
     || Name <- [~"alice", ~"bob", ~"carol"]
    ],
    {ok, Alice0} = fuin_group:create(Suite, ~"a group id", AliceKp, AlicePriv, #{}),
    {ok, #{welcome := {welcome, Welcome}}, Waiting} =
        fuin_group:commit(Alice0, #{proposals => [{add, BobKp}, {add, CarolKp}]}),
    {ok, Alice1} = fuin_group:merge(Waiting),
    {ok, Bob1} = fuin_group:join(Welcome, BobKp, BobPriv, #{}),
    {ok, Carol1} = fuin_group:join(Welcome, CarolKp, CarolPriv, #{}),
    {Suite, Alice1, Bob1, Carol1}.
