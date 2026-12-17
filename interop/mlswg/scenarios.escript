#!/usr/bin/env escript
-mode(compile).
-compile([warnings_as_errors]).

-define(LIMIT, 67108864).

%% Scenarios of the working group that are left out, and why.
skipped() ->
    Before = "names a resumption PSK of an epoch from before a member came in, ADR 0003",
    [
        {"commit", ~"all_together_alice_proposes", Before},
        {"commit", ~"all_together_bob_proposes", Before}
    ].

files() ->
    ["welcome_join", "application", "commit"].

main(["configs", From, To]) ->
    [written(File, From, To) || File <- files()],
    [
        io:format("skipped ~s/~s: ~s~n", [File, Script, Why])
     || {File, Script, Why} <- skipped()
    ],
    ok;
main(["check", Config, Result, Suites, Clients]) ->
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
    #{runs := Runs, mixed := Mixed, failures := Failures, notes := Notes} = fuin_harness_runs:check(
        scripts(Config), results(Result), list_to_integer(Suites), list_to_integer(Clients)
    ),
    [io:format("  ~s~n", [Failure]) || Failure <- Failures],
    [io:format("  not fuin: ~s~n", [Note]) || Note <- Notes],
    case Failures of
        [] -> io:format("~b runs, ~b of them with both clients~n", [Runs, Mixed]);
        _ -> halt(1)
    end;
main(_) ->
    io:format(
        standard_error,
        "scenarios.escript configs From To | check Config Result Suites Clients~n",
        []
    ),
    halt(2).

written(File, From, To) ->
    Name = File ++ ".json",
    Scripts = scripts(filename:join(From, Name)),
    Skipped = [Script || {In, Script, _} <- skipped(), In =:= File],
    [] = [Script || Script <- Skipped, not is_map_key(Script, Scripts)],
    Kept = maps:without(Skipped, Scripts),
    ok = file:write_file(filename:join(To, Name), json:encode(#{~"scripts" => Kept})).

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
