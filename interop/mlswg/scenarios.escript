#!/usr/bin/env escript
-mode(compile).
-compile([warnings_as_errors]).

-define(LIMIT, 67108864).

%% Scenarios of the working group that script what fuin refuses to do, with
%% the members who do it. fuin does not propose a resumption PSK from before a
%% member came in, and does not commit one along with an Add: ADR 0005. A run
%% passes if none of these members is fuin, and must end with the refusal if
%% one is. They go in a file of their own.
refused() ->
    #{
        ~"all_together_alice_proposes" => [~"alice"],
        ~"all_together_bob_proposes" => [~"alice", ~"bob"]
    }.

files() ->
    ["welcome_join", "application", "commit"].

main(["configs", From, To]) ->
    Left = lists:append([written(File, From, To) || File <- files()]),
    [] = maps:keys(refused()) -- [Script || {Script, _} <- Left],
    ok = file:write_file(
        filename:join(To, "refused.json"), json:encode(#{~"scripts" => maps:from_list(Left)})
    );
main(["check", Config, Result, Suites, Clients, Code]) ->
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
            suites => list_to_integer(Suites),
            clients => list_to_integer(Clients),
            code => list_to_integer(Code),
            refused => refused()
        }),
    [io:format("  ~s~n", [Failure]) || Failure <- Failures],
    case Failures of
        [] ->
            io:format("~b runs, ~b of them with both clients, ~b refused as they should be~n", [
                Runs, Mixed, Refused
            ]);
        _ ->
            halt(1)
    end;
main(_) ->
    io:format(
        standard_error,
        "scenarios.escript configs From To | check Config Result Suites Clients Code~n",
        []
    ),
    halt(2).

written(File, From, To) ->
    Name = File ++ ".json",
    Scripts = scripts(filename:join(From, Name)),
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
