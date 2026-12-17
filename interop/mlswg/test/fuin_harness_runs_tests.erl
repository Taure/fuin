-module(fuin_harness_runs_tests).

-include_lib("eunit/include/eunit.hrl").

-define(REFUSAL, ~"rpc error: code = InvalidArgument desc = psk").

alone_test() ->
    ?assertMatch(
        #{runs := 28, mixed := 0, refused := 0, failures := []},
        check(runs([1, 2, 3, 4, 5, 6, 7], [~"fuin"]), asked(7, 1, 0))
    ).

both_test() ->
    ?assertMatch(
        #{runs := 24, mixed := 16, refused := 0, failures := []},
        check(runs([2], [~"fuin", ~"OpenMLS"]), asked(1, 2, 0))
    ).

fewer_test() ->
    Runs = #{~"pair" := [_ | Pair]} = runs([2], [~"fuin", ~"OpenMLS"]),
    [_] = failures(Runs#{~"pair" := Pair}, asked(1, 2, 0)),
    [_, _] = failures(runs([2], [~"fuin"]), asked(1, 2, 0)),
    [_] = failures(maps:remove(~"pair", Runs), asked(1, 2, 0)),
    [_] = failures(Runs#{~"pair" := ~"nothing"}, asked(1, 2, 0)).

same_name_test() ->
    [_, _] = failures(runs([2], [~"fuin", ~"fuin"]), asked(1, 2, 0)).

lost_test() ->
    Runs = #{~"three" := Three} = runs([2], [~"fuin", ~"OpenMLS"]),
    Stuck = [
        Run#{~"actors" := Actors#{~"alice" := ~"OpenMLS"}}
     || #{~"actors" := Actors} = Run <- Three
    ],
    [_] = failures(Runs#{~"three" := Stuck}, asked(1, 2, 0)).

twice_test() ->
    Runs = #{~"pair" := [First, _ | Pair]} = runs([2], [~"fuin", ~"OpenMLS"]),
    [_] = failures(Runs#{~"pair" := [First, First | Pair]}, asked(1, 2, 0)).

ours_test() ->
    Runs = #{~"pair" := [First | Pair]} = runs([2], [~"fuin", ~"OpenMLS"]),
    #{~"actors" := #{~"alice" := ~"fuin", ~"bob" := ~"fuin"}} = First,
    [Failure] = failures(Runs#{~"pair" := [failed(First) | Pair]}, asked(1, 2, 1)),
    ?assertEqual(
        ~"pair: suite 2, encrypted handshake true, alice=fuin bob=fuin step 3: no ??",
        iolist_to_binary(Failure)
    ).

theirs_test() ->
    Theirs = #{~"alice" => ~"OpenMLS", ~"bob" => ~"OpenMLS"},
    Runs = changed(runs([2], [~"fuin", ~"OpenMLS"]), ~"pair", Theirs, fun failed/1),
    [First, _] = failures(Runs, asked(1, 2, 1)),
    ?assertMatch(<<"pair: no member is fuin, suite 2, ", _/binary>>, iolist_to_binary(First)).

unnamed_test() ->
    Theirs = #{~"alice" => ~"OpenMLS", ~"bob" => ~"OpenMLS"},
    Runs = changed(runs([2], [~"fuin", ~"OpenMLS"]), ~"pair", Theirs, fun(Run) ->
        failed(Run#{~"actors" := #{}})
    end),
    ?assertEqual(3, length(failures(Runs, asked(1, 2, 1)))).

code_test() ->
    Runs = #{~"pair" := [First | Pair]} = runs([2], [~"fuin"]),
    [Ended] = failures(Runs, asked(1, 1, 1)),
    ?assertEqual(~"the runner ended with 1, not 0", iolist_to_binary(Ended)),
    [_, _] = failures(Runs#{~"pair" := [failed(First) | Pair]}, asked(1, 1, 0)),
    [_] = failures(Runs, asked(1, 1, 124)).

%% In `pair`, bob does what fuin refuses to do, at step 3.
refused_test() ->
    Asked = (asked(1, 2, 1))#{refused := #{~"pair" => [{~"bob", 3}]}},
    Runs = runs([2], [~"fuin", ~"OpenMLS"]),
    Refused = each(Runs, ~"pair", fun
        (#{~"actors" := #{~"bob" := ~"fuin"}} = Run) -> refused(Run);
        (Run) -> Run
    end),
    ?assertMatch(#{refused := 4, stopped := 4, failures := []}, check(Refused, Asked)),
    [_, _, _, _, Ended] = failures(Runs, Asked),
    ?assertEqual(~"the runner ended with 1, not 0", iolist_to_binary(Ended)),
    ?assertEqual(4, length(failures(each(Runs, ~"pair", fun refused/1), Asked))),
    Other = each(Refused, ~"pair", fun
        (#{~"error" := _} = Run) -> failed(Run);
        (Run) -> Run
    end),
    ?assertEqual(4, length(failures(Other, Asked))),
    Unnamed = each(Refused, ~"pair", fun
        (#{~"error" := _} = Run) -> Run#{~"actors" := #{}};
        (Run) -> Run
    end),
    ?assertEqual(5, length(failures(Unnamed, Asked))),
    Elsewhere = each(Refused, ~"pair", fun
        (#{~"error" := _} = Run) -> Run#{~"failed_step" := 2};
        (Run) -> Run
    end),
    ?assertEqual(4, length(failures(Elsewhere, Asked))),
    Unsaid = each(Refused, ~"pair", fun
        (#{~"error" := _} = Run) -> maps:remove(~"error", Run);
        (Run) -> Run
    end),
    ?assertEqual(4, length(failures(Unsaid, Asked))),
    Alone = each(runs([2], [~"fuin"]), ~"pair", fun refused/1),
    ?assertMatch(
        #{refused := 2, failures := []},
        check(Alone, (asked(1, 1, 1))#{refused := #{~"pair" => [{~"bob", 3}]}})
    ).

%% Either of two members does it, alice at a later step than bob: the run
%% ends at the first step at which fuin is the one.
either_test() ->
    Asked = (asked(1, 2, 1))#{refused := #{~"pair" => [{~"alice", 5}, {~"bob", 3}]}},
    Runs = runs([2], [~"fuin", ~"OpenMLS"]),
    Refused = each(Runs, ~"pair", fun
        (#{~"actors" := #{~"bob" := ~"fuin"}} = Run) -> refused(Run);
        (#{~"actors" := #{~"alice" := ~"fuin"}} = Run) -> (refused(Run))#{~"failed_step" := 5};
        (Run) -> Run
    end),
    ?assertMatch(#{refused := 6, stopped := 6, failures := []}, check(Refused, Asked)),
    Late = each(Refused, ~"pair", fun
        (#{~"actors" := #{~"alice" := ~"fuin", ~"bob" := ~"fuin"}} = Run) ->
            Run#{~"failed_step" := 5};
        (Run) ->
            Run
    end),
    ?assertEqual(2, length(failures(Late, Asked))).

nothing_test() ->
    Asked = asked(1, 1, 0),
    ?assertMatch(#{failures := [_]}, fuin_harness_runs:check(#{}, #{}, Asked)),
    ?assertMatch(#{failures := [_]}, fuin_harness_runs:check(scripts(), none, Asked)),
    ?assertMatch(
        #{failures := [_, _, _, _]},
        check(#{~"pair" => [1, 1], ~"three" => []}, asked(1, 1, 1))
    ),
    ?assertMatch(
        #{failures := [_]},
        fuin_harness_runs:check(#{~"pair" => ~"steps"}, #{~"pair" => []}, Asked)
    ).

asked(Suites, Clients, Code) ->
    #{suites => Suites, clients => Clients, code => Code, refused => #{}}.

check(Runs, Asked) ->
    fuin_harness_runs:check(scripts(), Runs, Asked).

failures(Runs, Asked) ->
    #{failures := Failures} = check(Runs, Asked),
    Failures.

failed(Run) ->
    Run#{~"failed_step" => 3, ~"error" => <<"no ", 27, 200>>}.

refused(Run) ->
    Run#{~"failed_step" => 3, ~"error" => ?REFUSAL}.

each(Runs, Script, Change) ->
    Runs#{Script := [Change(Run) || Run <- maps:get(Script, Runs)]}.

changed(Runs, Script, Actors, Change) ->
    each(Runs, Script, fun
        (#{~"actors" := Named} = Run) when Named =:= Actors -> Change(Run);
        (Run) -> Run
    end).

scripts() ->
    #{
        ~"pair" => [
            #{~"action" => ~"createGroup", ~"actor" => ~"alice", ~"members" => [~"bob"]},
            #{~"action" => ~"installExternalPSK", ~"clients" => [~"alice", ~"carol"]},
            #{~"action" => ~"fullCommit", ~"actor" => ~"alice", ~"members" => [~"dave"]}
        ],
        ~"three" => [
            #{~"action" => ~"createGroup", ~"actor" => ~"alice"},
            #{~"action" => ~"createKeyPackage", ~"actor" => ~"bob"},
            #{
                ~"action" => ~"externalJoin",
                ~"actor" => ~"alice",
                ~"joiner" => ~"carol",
                ~"members" => [~"bob"]
            }
        ]
    }.

runs(Suites, Clients) ->
    #{
        ~"pair" => runs(Suites, Clients, [~"alice", ~"bob"]),
        ~"three" => runs(Suites, Clients, [~"alice", ~"bob", ~"carol"])
    }.

runs(Suites, Clients, Members) ->
    [
        #{~"cipher_suite" => Suite, ~"encrypt_flag" => Encrypted, ~"actors" => Actors}
     || Suite <- Suites, Encrypted <- [true, false], Actors <- ways(Members, Clients)
    ].

ways([], _) ->
    [#{}];
ways([Member | Members], Clients) ->
    [Way#{Member => Client} || Client <- Clients, Way <- ways(Members, Clients)].
