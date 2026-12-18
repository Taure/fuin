-module(fuin_guide_tests).

-include_lib("eunit/include/eunit.hrl").

%% The code of the guides, run. A change here is a change there.

start_test() ->
    {ok, Suite} = fuin_suite:find(1),
    Forever = {0, 16#FFFFFFFFFFFFFFFF},
    {AliceKp, AlicePriv} = fuin_key_package:new(
        Suite, fuin_suite:key_pair(Suite), ~"alice", Forever
    ),
    {BobKp, BobPriv} = fuin_key_package:new(Suite, fuin_suite:key_pair(Suite), ~"bob", Forever),

    Published = fuin_encode:message({key_package, BobKp}),
    {ok, {key_package, BobKp}} = fuin_decode:message(Published),

    {ok, Alice0} = fuin_group:create(Suite, ~"a group id", AliceKp, AlicePriv, #{}),
    {ok, #{commit := Commit, welcome := {welcome, Welcome}, dropped := []}, Waiting} =
        fuin_group:commit(Alice0, #{proposals => [{add, BobKp}]}),
    true = is_binary(fuin_encode:message(Commit)),
    {ok, Alice1} = fuin_group:merge(Waiting),
    {ok, Bob1} = fuin_group:join(Welcome, BobKp, BobPriv, #{}),

    {ok, Message, Alice2} = fuin_group:seal(Alice1, ~"hello", #{}),
    {ok, Received} = fuin_decode:message(fuin_encode:message(Message)),
    {ok, {application, 0, ~"hello"}, Bob2} = fuin_group:handle(Bob1, Received, #{}),

    ?assertEqual(1, fuin_group:epoch(Alice2)),
    ?assertEqual(~"a group id", fuin_group:id(Bob2)),
    ?assertEqual(1, fuin_group:me(Bob2)),
    [{0, #{credential := {basic, ~"alice"}}}, {1, #{credential := {basic, ~"bob"}}}] =
        fuin_group:members(Bob2),
    ?assertEqual(fuin_group:authenticator(Alice2), fuin_group:authenticator(Bob2)),
    ?assertEqual(
        fuin_group:export(Alice2, ~"media", ~"call 7", 32),
        fuin_group:export(Bob2, ~"media", ~"call 7", 32)
    ),

    ?assertEqual(Bob2, binary_to_term(term_to_binary(Bob2))),
    {error, used} = fuin_group:handle(Bob2, Received, #{}),
    {error, own} = fuin_group:handle(Alice2, Received, #{}).

changes_test() ->
    {Suite, Alice0, Bob0, Carol0} = three(),

    %% Bob proposes, Alice commits.
    {ok, Proposal, Bob1} = fuin_group:propose(Bob0, {remove, 2}, #{}),
    {ok, {proposal, 1, Ref}, Alice1} = fuin_group:handle(Alice0, Proposal, #{}),
    {ok, {proposal, 1, Ref}, Carol1} = fuin_group:handle(Carol0, Proposal, #{}),
    [{Ref, 1, {remove, 2}}] = fuin_group:proposals(Alice1),
    {ok, #{commit := Commit, welcome := undefined, dropped := []}, Waiting} =
        fuin_group:commit(Alice1, #{}),
    {ok, Alice2} = fuin_group:merge(Waiting),
    {ok, {commit, 0}, Bob2} = fuin_group:handle(Bob1, Commit, #{}),
    {ok, {removed, 0}, _} = fuin_group:handle(Carol1, Commit, #{}),
    [{0, _}, {1, _}] = fuin_group:members(Bob2),

    %% New keys: an Update that another commits, or a commit of one's own.
    {ok, Update, Bob3} = fuin_group:propose(Bob2, update, #{}),
    {ok, {proposal, 1, _}, Alice3} = fuin_group:handle(Alice2, Update, #{}),
    {ok, #{commit := Commit2}, Waiting2} = fuin_group:commit(Alice3, #{}),
    {ok, Alice4} = fuin_group:merge(Waiting2),
    {ok, {commit, 0}, Bob4} = fuin_group:handle(Bob3, Commit2, #{}),
    {ok, #{commit := Commit3}, Waiting3} = fuin_group:commit(Bob4, #{}),
    {ok, Bob5} = fuin_group:merge(Waiting3),
    {ok, {commit, 1}, Alice5} = fuin_group:handle(Alice4, Commit3, #{}),

    %% A commit the delivery service refuses.
    {ok, _, Waiting4} = fuin_group:commit(Alice5, #{}),
    {error, staged} = fuin_group:commit(Waiting4, #{}),
    Alice6 = fuin_group:discard(Waiting4),
    {error, nothing} = fuin_group:merge(Alice6),

    %% A PSK both hold.
    Psks = #{~"psk id" => crypto:strong_rand_bytes(32)},
    {ok, #{commit := Commit4}, Waiting5} =
        fuin_group:commit(Alice6, #{proposals => [{psk, ~"psk id"}], psks => Psks}),
    {ok, Alice7} = fuin_group:merge(Waiting5),
    {error, psk} = fuin_group:handle(Bob5, Commit4, #{}),
    {ok, {commit, 0}, Bob6} = fuin_group:handle(Bob5, Commit4, #{psks => Psks}),
    ?assertEqual(fuin_group:authenticator(Alice7), fuin_group:authenticator(Bob6)),

    %% The tree outside the Welcome.
    {DaveKp, DavePriv} = fuin_key_package:new(
        Suite, fuin_suite:key_pair(Suite), ~"dave", {0, 16#FFFFFFFFFFFFFFFF}
    ),
    {ok, #{welcome := {welcome, Welcome}}, Waiting6} =
        fuin_group:commit(Alice7, #{proposals => [{add, DaveKp}], ratchet_tree => false}),
    {ok, Alice8} = fuin_group:merge(Waiting6),
    {error, no_tree} = fuin_group:join(Welcome, DaveKp, DavePriv, #{}),
    {ok, Dave} = fuin_group:join(Welcome, DaveKp, DavePriv, #{tree => fuin_group:tree(Alice8)}),
    ?assertEqual(2, fuin_group:me(Dave)).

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
    {error, lifetime} = fuin_group:commit(Alice, #{proposals => [{add, Old}], now => Now}),
    {ok, _, _} = fuin_group:commit(Alice, #{proposals => [{add, Old}]}).

outside_test() ->
    {Suite, Alice0, Bob0, _} = three(),
    {group_info, GroupInfo} = fuin_group:group_info(Alice0, #{}),
    {DaveKp, DavePriv} = fuin_key_package:new(
        Suite, fuin_suite:key_pair(Suite), ~"dave", {0, 16#FFFFFFFFFFFFFFFF}
    ),
    {ok, Commit, Dave0} = fuin_group:enter(GroupInfo, DaveKp, DavePriv, #{}),

    {error, unsupported} = fuin_group:handle(Alice0, Commit, #{}),
    {ok, #{credential := {basic, ~"dave"}}, undefined} = fuin_group:entering(Commit),
    {ok, {entered, 3, undefined}, Alice1} = fuin_group:handle(Alice0, Commit, #{external => join}),
    {ok, {entered, 3, undefined}, Bob1} = fuin_group:handle(Bob0, Commit, #{external => join}),

    {ok, Message, _} = fuin_group:seal(Dave0, ~"I am in", #{}),
    {ok, {application, 3, ~"I am in"}, _} = fuin_group:handle(Alice1, Message, #{}),

    %% Bob lost his state and takes his own leaf back.
    {group_info, GroupInfo2} = fuin_group:group_info(Alice1, #{}),
    {BobKp, BobPriv} = fuin_key_package:new(
        Suite, fuin_suite:key_pair(Suite), ~"bob", {0, 16#FFFFFFFFFFFFFFFF}
    ),
    {ok, Commit2, Bob2} = fuin_group:enter(GroupInfo2, BobKp, BobPriv, #{
        proposals => [{remove, fuin_group:me(Bob1)}]
    }),
    {ok, _, 1} = fuin_group:entering(Commit2),
    {error, unsupported} = fuin_group:handle(Alice1, Commit2, #{external => join}),
    {ok, {entered, 1, 1}, _} = fuin_group:handle(Alice1, Commit2, #{external => {replace, 1}}),
    ?assertEqual(1, fuin_group:me(Bob2)).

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
