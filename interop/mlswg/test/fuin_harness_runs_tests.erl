-module(fuin_harness_runs_tests).

-include_lib("eunit/include/eunit.hrl").

alone_test() ->
    ?assertMatch(
        #{runs := 28, mixed := 0, failures := [], notes := []},
        fuin_harness_runs:check(scripts(), runs([1, 2, 3, 4, 5, 6, 7], [~"fuin"]), 7, 1)
    ).

both_test() ->
    ?assertMatch(
        #{runs := 24, mixed := 16, failures := [], notes := []},
        fuin_harness_runs:check(scripts(), runs([2], [~"fuin", ~"OpenMLS"]), 1, 2)
    ).

fewer_test() ->
    Runs = #{~"pair" := [_ | Pair]} = runs([2], [~"fuin", ~"OpenMLS"]),
    [_] = failures(Runs#{~"pair" := Pair}, 1, 2),
    [_, _] = failures(runs([2], [~"fuin"]), 1, 2),
    [_] = failures(maps:remove(~"pair", Runs), 1, 2),
    [_] = failures(Runs#{~"pair" := ~"nothing"}, 1, 2).

same_name_test() ->
    [_, _] = failures(runs([2], [~"fuin", ~"fuin"]), 1, 2).

lost_test() ->
    Runs = #{~"three" := Three} = runs([2], [~"fuin", ~"OpenMLS"]),
    Stuck = [
        Run#{~"actors" := Actors#{~"alice" := ~"OpenMLS"}}
     || #{~"actors" := Actors} = Run <- Three
    ],
    [_] = failures(Runs#{~"three" := Stuck}, 1, 2).

twice_test() ->
    Runs = #{~"pair" := [First, _ | Pair]} = runs([2], [~"fuin", ~"OpenMLS"]),
    [_] = failures(Runs#{~"pair" := [First, First | Pair]}, 1, 2).

ours_test() ->
    Runs = #{~"pair" := [First | Pair]} = runs([2], [~"fuin", ~"OpenMLS"]),
    #{~"actors" := #{~"alice" := ~"fuin", ~"bob" := ~"fuin"}} = First,
    [Failure] = failures(Runs#{~"pair" := [failed(First) | Pair]}, 1, 2),
    ?assertEqual(
        ~"pair: suite 2, encrypted handshake true, alice=fuin bob=fuin step 3: no ??",
        iolist_to_binary(Failure)
    ).

theirs_test() ->
    Runs = #{~"pair" := Pair} = runs([2], [~"fuin", ~"OpenMLS"]),
    Failed = [
        case Actors of
            #{~"alice" := ~"OpenMLS", ~"bob" := ~"OpenMLS"} -> failed(Run);
            _ -> Run
        end
     || #{~"actors" := Actors} = Run <- Pair
    ],
    ?assertMatch(
        #{failures := [], notes := [_, _]},
        fuin_harness_runs:check(scripts(), Runs#{~"pair" := Failed}, 1, 2)
    ).

unnamed_test() ->
    Runs = #{~"pair" := Pair} = runs([2], [~"fuin", ~"OpenMLS"]),
    Empty = [
        case Actors of
            #{~"alice" := ~"OpenMLS", ~"bob" := ~"OpenMLS"} -> failed(Run#{~"actors" := #{}});
            _ -> Run
        end
     || #{~"actors" := Actors} = Run <- Pair
    ],
    #{failures := Failures, notes := []} = fuin_harness_runs:check(
        scripts(), Runs#{~"pair" := Empty}, 1, 2
    ),
    ?assertEqual(3, length(Failures)).

alone_failed_test() ->
    Runs = #{~"pair" := [First | Pair]} = runs([2], [~"OpenMLS"]),
    ?assertMatch(
        #{failures := [_], notes := []},
        fuin_harness_runs:check(scripts(), Runs#{~"pair" := [failed(First) | Pair]}, 1, 1)
    ).

nothing_test() ->
    ?assertMatch(#{failures := [_]}, fuin_harness_runs:check(#{}, #{}, 7, 1)),
    ?assertMatch(#{failures := [_]}, fuin_harness_runs:check(scripts(), none, 7, 1)),
    ?assertMatch(
        #{failures := [_, _, _, _]},
        fuin_harness_runs:check(scripts(), #{~"pair" => [1, 1], ~"three" => []}, 1, 1)
    ),
    ?assertMatch(
        #{failures := [_]},
        fuin_harness_runs:check(#{~"pair" => ~"steps"}, #{~"pair" => []}, 1, 1)
    ).

failures(Runs, Suites, Clients) ->
    #{failures := Failures} = fuin_harness_runs:check(scripts(), Runs, Suites, Clients),
    Failures.

failed(Run) ->
    Run#{~"failed_step" => 3, ~"error" => <<"no ", 27, 200>>}.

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
            #{~"action" => ~"createKeyPackage", ~"actor" => ~"carol"}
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
