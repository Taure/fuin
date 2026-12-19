-module(fuin_harness_runs_tests).

-include_lib("eunit/include/eunit.hrl").

-define(REFUSAL, ~"rpc error: code = InvalidArgument desc = psk").

alone_test() ->
    ?assertMatch(
        #{runs := 28, mixed := 0, refused := 0, failures := []},
        check(runs([1, 2, 3, 4, 5, 6, 7], [~"fuin"]), asked(lists:seq(1, 7), 1, 0))
    ).

both_test() ->
    ?assertMatch(
        #{runs := 24, mixed := 16, refused := 0, failures := []},
        check(runs([2], [~"fuin", ~"OpenMLS"]), asked([2], 2, 0))
    ).

%% Who asks to be added and who is listed to propose from outside are handed
%% to a client like any member.
outside_test() ->
    Scripts = #{
        ~"outside" => [
            #{~"action" => ~"createGroup", ~"actor" => ~"alice"},
            #{~"action" => ~"newMemberAddProposal", ~"actor" => ~"alice", ~"joiner" => ~"bob"},
            #{~"action" => ~"addExternalSigner", ~"actor" => ~"alice", ~"signer" => ~"ds"}
        ]
    },
    Runs = #{~"outside" => runs([2], [~"fuin", ~"OpenMLS"], [~"alice", ~"bob", ~"ds"])},
    ?assertMatch(
        #{runs := 16, mixed := 12, failures := []},
        fuin_harness_runs:check(Scripts, Runs, asked([2], 2, 0))
    ).

fewer_test() ->
    Runs = #{~"pair" := [_ | Pair]} = runs([2], [~"fuin", ~"OpenMLS"]),
    [_, _] = failures(Runs#{~"pair" := Pair}, asked([2], 2, 0)),
    [_, _, _, _] = failures(runs([2], [~"fuin"]), asked([2], 2, 0)),
    [_] = failures(maps:remove(~"pair", Runs), asked([2], 2, 0)),
    [_] = failures(Runs#{~"pair" := ~"nothing"}, asked([2], 2, 0)).

same_name_test() ->
    [_, _] = failures(runs([2], [~"fuin", ~"fuin"]), asked([2], 2, 0)).

lost_test() ->
    Runs = #{~"three" := Three} = runs([2], [~"fuin", ~"OpenMLS"]),
    Stuck = [
        Run#{~"actors" := Actors#{~"alice" := ~"OpenMLS"}}
     || #{~"actors" := Actors} = Run <- Three
    ],
    [_] = failures(Runs#{~"three" := Stuck}, asked([2], 2, 0)).

twice_test() ->
    Runs = #{~"pair" := [First, _ | Pair]} = runs([2], [~"fuin", ~"OpenMLS"]),
    [_] = failures(Runs#{~"pair" := [First, First | Pair]}, asked([2], 2, 0)).

ours_test() ->
    Runs = #{~"pair" := [First | Pair]} = runs([2], [~"fuin", ~"OpenMLS"]),
    #{~"actors" := #{~"alice" := ~"fuin", ~"bob" := ~"fuin"}} = First,
    [Failure] = failures(Runs#{~"pair" := [failed(First) | Pair]}, asked([2], 2, 1)),
    ?assertEqual(
        ~"pair: suite 2, encrypted handshake true, alice=fuin bob=fuin step 3: no ??",
        iolist_to_binary(Failure)
    ).

theirs_test() ->
    Theirs = #{~"alice" => ~"OpenMLS", ~"bob" => ~"OpenMLS"},
    Runs = changed(runs([2], [~"fuin", ~"OpenMLS"]), ~"pair", Theirs, fun failed/1),
    [First, _] = failures(Runs, asked([2], 2, 1)),
    ?assertMatch(<<"pair: no member is fuin, suite 2, ", _/binary>>, iolist_to_binary(First)).

unnamed_test() ->
    Theirs = #{~"alice" => ~"OpenMLS", ~"bob" => ~"OpenMLS"},
    Runs = changed(runs([2], [~"fuin", ~"OpenMLS"]), ~"pair", Theirs, fun(Run) ->
        failed(Run#{~"actors" := #{}})
    end),
    ?assertEqual(3, length(failures(Runs, asked([2], 2, 1)))).

code_test() ->
    Runs = #{~"pair" := [First | Pair]} = runs([2], [~"fuin"]),
    [Ended] = failures(Runs, asked([2], 1, 1)),
    ?assertEqual(~"the runner ended with 1, not 0", iolist_to_binary(Ended)),
    [_, _] = failures(Runs#{~"pair" := [failed(First) | Pair]}, asked([2], 1, 0)),
    [_] = failures(Runs, asked([2], 1, 124)).

%% In `pair`, bob does what fuin refuses to do, at step 3.
refused_test() ->
    Asked = (asked([2], 2, 1))#{refused := #{~"pair" => [{~"bob", 3}]}},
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
        check(Alone, (asked([2], 1, 1))#{refused := #{~"pair" => [{~"bob", 3}]}})
    ).

%% Either of two members does it, alice at a later step than bob: the run
%% ends at the first step at which fuin is the one.
either_test() ->
    Asked = (asked([2], 2, 1))#{refused := #{~"pair" => [{~"alice", 5}, {~"bob", 3}]}},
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
    Asked = asked([2], 1, 0),
    ?assertMatch(#{failures := [_]}, fuin_harness_runs:check(#{}, #{}, Asked)),
    ?assertMatch(#{failures := [_]}, fuin_harness_runs:check(scripts(), none, Asked)),
    ?assertMatch(
        #{failures := [_, _, _, _, _, _]},
        check(#{~"pair" => [1, 1], ~"three" => []}, asked([2], 1, 1))
    ),
    ?assertMatch(
        #{failures := [_]},
        fuin_harness_runs:check(#{~"pair" => ~"steps"}, #{~"pair" => []}, Asked)
    ).

%% One way to hand the members out for each suite and handshake, drawn by
%% the runner: the count is known, and with two clients each run has both.
drawn_test() ->
    Mine = crowd([{~"fuin", 70}]),
    Both = crowd([{~"fuin", 40}, {~"OpenMLS", 30}]),
    Other = crowd([{~"OpenMLS", 40}, {~"fuin", 30}]),
    ?assertMatch(
        #{runs := 14, mixed := 0, failures := []},
        drawn(lists:seq(1, 7), [{true, Mine}, {false, Mine}], lists:seq(1, 7), 1)
    ),
    ?assertMatch(
        #{runs := 2, mixed := 2, failures := []},
        drawn([2], [{true, Both}, {false, Other}], [2], 2)
    ),
    #{failures := [_]} = drawn([2], [{true, Both}, {false, Mine}], [2], 2),
    #{failures := [_, _]} = drawn([2, 2], [{true, Both}, {false, Other}], [2], 2),
    #{failures := [_]} = drawn([2], [{true, Both}, {true, Other}], [2], 2),
    #{failures := [_, _]} = drawn([2], [{true, Both}], [2], 2),
    #{failures := [_]} = drawn([2], [{true, Mine}, {true, Mine}], [2], 1),
    #{failures := [_, _]} = fuin_harness_runs:check(
        steps(Both), #{~"crowd" => [run(2, true, Both), run(2, false, Other)]}, asked([2], 2, 0)
    ).

%% Who gets which member is drawn only where there are many of them.
few_test() ->
    Many = crowd([{~"fuin", 32}, {~"OpenMLS", 32}]),
    Few = crowd([{~"fuin", 32}, {~"OpenMLS", 31}]),
    #{failures := []} = drawn([2], [{true, Many}, {false, Many}], [2], 2),
    #{failures := [Failure]} = drawn([2], [{true, Few}, {false, Few}], [2], 2),
    ?assertEqual(~"crowd: 63 members are too few to draw", iolist_to_binary(Failure)).

%% A failed run of many members says how many each client got, for the first
%% few clients.
crowd_test() ->
    Both = crowd([{~"fuin", 40}, {~"OpenMLS", 30}]),
    #{failures := [Failure, Ended]} = fuin_harness_runs:check(
        steps(Both),
        #{~"crowd" => [run(2, true, Both), failed(run(2, false, Both))]},
        (asked([2], 2, 0))#{ways => drawn}
    ),
    ?assertEqual(
        <<"crowd: suite 2, encrypted handshake false, 30 members to OpenMLS ",
            "40 members to fuin step 3: no ??">>,
        iolist_to_binary(Failure)
    ),
    ?assertEqual(~"the runner ended with 0, not 1", iolist_to_binary(Ended)),
    Many = crowd([{~"fuin", 13} | [{integer_to_binary(Each), 13} || Each <- lists:seq(1, 5)]]),
    #{failures := [Listed]} = fuin_harness_runs:check(
        steps(Many),
        #{~"crowd" => [run(2, true, Many), failed(run(2, false, Many))]},
        (asked([2], 2, 1))#{ways => drawn}
    ),
    ?assertEqual(
        <<"crowd: suite 2, encrypted handshake false, 13 members to 1 13 members to 2 ",
            "13 members to 3 13 members to 4 and 2 more clients step 3: no ??">>,
        iolist_to_binary(Listed)
    ).

%% Up to 16 members are named.
named_test() ->
    Named = fun(Count) ->
        Actors = crowd([{~"fuin", Count}]),
        #{failures := [Failure]} = fuin_harness_runs:check(
            steps(Actors),
            #{~"crowd" => [failed(run(2, true, Actors)), run(2, false, Actors)]},
            asked([2], 1, 1)
        ),
        iolist_to_binary(Failure)
    end,
    ?assertMatch(
        <<"crowd: suite 2, encrypted handshake true, member10=fuin member11=fuin ", _/binary>>,
        Named(16)
    ),
    ?assertEqual(
        ~"crowd: suite 2, encrypted handshake true, 17 members to fuin step 3: no ??",
        Named(17)
    ).

%% A run is held to the suite it was asked for, and each suite asked for to
%% its share of the runs.
suite_test() ->
    Five = runs([5], [~"fuin"]),
    ?assertMatch(#{failures := []}, check(Five, asked([5], 1, 0))),
    ?assertEqual(
        [
            ~"pair: a run on suite 5, which was not asked for",
            ~"pair: 0 runs on suite 2, not 2",
            ~"three: a run on suite 5, which was not asked for",
            ~"three: 0 runs on suite 2, not 2"
        ],
        told(Five, asked([2], 1, 0))
    ),
    Both = crowd([{~"fuin", 40}, {~"OpenMLS", 30}]),
    ?assertEqual(
        [~"crowd: a run on suite 5, which was not asked for", ~"crowd: 0 runs on suite 2, not 2"],
        [
            iolist_to_binary(Failure)
         || Failure <- maps:get(failures, drawn([5], [{true, Both}, {false, Both}], [2], 2))
        ]
    ),
    ?assertEqual(
        [
            ~"pair: a run on suite 8, which was not asked for",
            ~"pair: 0 runs on suite 7, not 2",
            ~"three: a run on suite 8, which was not asked for",
            ~"three: 0 runs on suite 7, not 2"
        ],
        told(runs([1, 2, 3, 4, 5, 6, 8], [~"fuin"]), asked(lists:seq(1, 7), 1, 0))
    ),
    Six = runs([1, 2, 3, 4, 5, 6], [~"fuin"]),
    Odd = runs([6], [~"other"]),
    Uneven = #{Script => Runs ++ maps:get(Script, Odd) || Script := Runs <- Six},
    ?assertEqual(
        [
            ~"pair: 4 runs on suite 6, not 2",
            ~"pair: 0 runs on suite 7, not 2",
            ~"three: 4 runs on suite 6, not 2",
            ~"three: 0 runs on suite 7, not 2"
        ],
        told(Uneven, asked(lists:seq(1, 7), 1, 0))
    ),
    Strays = Five#{
        ~"pair" := [
            #{~"encrypt_flag" => true, ~"actors" => #{~"alice" => ~"fuin", ~"bob" => ~"fuin"}},
            run(1.0, true, #{}),
            run(1 bsl 64, true, #{})
            | maps:get(~"pair", Five)
        ]
    },
    [Counts, Other | _] = told(Strays, asked([5], 1, 1)),
    ?assertMatch(<<"pair: 5 runs, ", _/binary>>, Counts),
    ?assertEqual(~"pair: a run on suite ?, which was not asked for, and on 2 more such", Other),
    ?assertMatch(
        #{failures := ["no scenarios, or no runs"]},
        apply(fuin_harness_runs, check, [scripts(), Five, asked([], 1, 0)])
    ).

told(Runs, Asked) ->
    [iolist_to_binary(Failure) || Failure <- failures(Runs, Asked)].

%% Members by name, each with the client it is handed to.
crowd(Counts) ->
    Clients = [Client || {Client, Count} <- Counts, _ <- lists:seq(1, Count)],
    maps:from_list(
        lists:zip(
            [
                <<"member", (integer_to_binary(9 + Each))/binary>>
             || Each <- lists:seq(1, length(Clients))
            ],
            Clients
        )
    ).

steps(Actors) ->
    #{~"crowd" => [#{~"actor" => Actor, ~"action" => ~"createKeyPackage"} || Actor := _ <- Actors]}.

run(Suite, Encrypted, Actors) ->
    #{~"cipher_suite" => Suite, ~"encrypt_flag" => Encrypted, ~"actors" => Actors}.

%% The runs of a scenario that is drawn: for each suite one with each of the
%% handshakes given, and who got which member in it.
drawn(Suites, Each, Asked, Clients) ->
    [{_, Actors} | _] = Each,
    fuin_harness_runs:check(
        steps(Actors),
        #{
            ~"crowd" => [
                run(Suite, Encrypted, Given)
             || Suite <- Suites, {Encrypted, Given} <- Each
            ]
        },
        (asked(Asked, Clients, 0))#{ways => drawn}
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
