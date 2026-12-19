#!/usr/bin/env escript
-mode(compile).
-compile([warnings_as_errors]).

-define(LIMIT, 67108864).
-define(SHOWN, 100).

%% Scenarios of the working group that script what fuin refuses to do, with
%% the members who do it and the step at which each does. fuin does not
%% propose a resumption PSK from before a member came in, steps 13, and does
%% not commit one along with an Add, step 16: ADR 0005. A run passes if none
%% of these members is fuin, and must end with the refusal at the first such
%% step if one is. They go in a file of their own.
refused() ->
    #{
        ~"all_together_alice_proposes" => [{~"alice", 13}],
        ~"all_together_bob_proposes" => [{~"bob", 13}, {~"alice", 16}]
    }.

%% Scenarios that need what fuin does not do at all, by file. They are not
%% run: `external_reinit` ends in a ReInit.
left_out() ->
    #{"external_proposals" => [~"external_reinit"]}.

files() ->
    ["welcome_join", "application", "commit", "external_join", "external_proposals"].

%% One scenario of hundreds of members. The runner hands them to the clients
%% one way, which it draws, and not every way there is.
drawn() ->
    ["deep_random"].

main(["configs", From, To, Drawn]) ->
    Left = lists:append([written(File, From, To) || File <- files()]),
    [] = maps:keys(refused()) -- [Script || {Script, _} <- Left],
    ok = file:write_file(
        filename:join(To, "refused.json"), json:encode(#{~"scripts" => maps:from_list(Left)})
    ),
    [[] = written(File, From, Drawn) || File <- drawn()],
    ok;
main(["check", Config, Result, Suite, Clients, Code, Ways]) ->
    true = code:add_patha(
        filename:join([
            filename:dirname(escript:script_name()),
            "_build",
            "default",
            "lib",
            "fuin_harness",
            "ebin"
        ])
    ),
    #{runs := Runs, mixed := Mixed, refused := Refused, failures := Failures} =
        fuin_harness_runs:check(scripts(Config), results(Result), #{
            suites => suites(list_to_integer(Suite)),
            clients => list_to_integer(Clients),
            code => list_to_integer(Code),
            refused => refused(),
            ways => ways(Ways)
        }),
    [io:format("  ~s~n", [Failure]) || Failure <- lists:sublist(Failures, ?SHOWN)],
    [
        io:format("  and ~b more failures~n", [length(Failures) - ?SHOWN])
     || length(Failures) > ?SHOWN
    ],
    case Failures of
        [] ->
            io:format("~b runs, ~b of them with both clients~s~n", [
                Runs,
                Mixed,
                [io_lib:format(", ~b refused as they should be", [Refused]) || Refused > 0]
            ]);
        _ ->
            halt(1)
    end;
main(_) ->
    io:format(
        standard_error,
        "scenarios.escript configs From To Drawn | "
        "check Config Result Suite Clients Code all|drawn~n",
        []
    ),
    halt(2).

%% Suite 0 is all of them to the runner.
suites(0) -> lists:seq(1, 7);
suites(Suite) when Suite >= 1, Suite =< 7 -> [Suite].

ways("all") -> all;
ways("drawn") -> drawn.

written(File, From, To) ->
    Name = File ++ ".json",
    Scripts = maps:without(maps:get(File, left_out(), []), scripts(filename:join(From, Name))),
    Kept = maps:without(maps:keys(refused()), Scripts),
    ok = file:write_file(filename:join(To, Name), json:encode(#{~"scripts" => Kept})),
    maps:to_list(maps:with(maps:keys(refused()), Scripts)).

scripts(Path) ->
    true = filelib:file_size(Path) =< ?LIMIT,
    {ok, Bin} = file:read_file(Path),
    #{~"scripts" := Scripts} = json:decode(Bin),
    true = is_map(Scripts),
    Scripts.

results(Path) ->
    try
        scripts(Path)
    catch
        _:_ -> none
    end.
