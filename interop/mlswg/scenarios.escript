#!/usr/bin/env escript
-mode(compile).
-compile([warnings_as_errors]).

%% Scenarios of the working group that are left out, and why. A whole file
%% that is left out is not fetched: branch, external_join, external_proposals,
%% reinit and deep_random need what ADR 0003 refuses.
skipped() ->
    Before = "proposes a resumption PSK of an epoch from before a member came in",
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
main(["check", Config, Result, Count]) ->
    Scripts = scripts(Config),
    Results = scripts(Result),
    Expected = list_to_integer(Count),
    Failures = [
        {Script, Failure}
     || Script <- lists:sort(maps:keys(Scripts)),
        Failure <- failures(maps:get(Script, Results, []), Expected)
    ],
    [io:format("  ~s: ~s~n", [Script, Failure]) || {Script, Failure} <- Failures],
    case Failures of
        [] -> io:format("~b scenarios, ~b runs each~n", [map_size(Scripts), Expected]);
        _ -> halt(1)
    end;
main(_) ->
    io:format(
        standard_error, "scenarios.escript configs From To | check Config Result Count~n", []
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
    {ok, Bin} = file:read_file(Path),
    #{~"scripts" := Scripts} = json:decode(Bin),
    true = is_map(Scripts),
    Scripts.

failures(Results, Expected) when is_list(Results), length(Results) =:= Expected ->
    [Failure || Result <- Results, Failure <- failure(Result)];
failures(Results, Expected) when is_list(Results) ->
    [io_lib:format("~b runs, not ~b", [length(Results), Expected])];
failures(_, _) ->
    ["no list of runs"].

failure(#{~"failed_step" := Step} = Result) ->
    [
        io_lib:format("suite ~s, encrypted handshake ~s, step ~s: ~s", [
            shown(maps:get(~"cipher_suite", Result, ~"?")),
            shown(maps:get(~"encrypt_flag", Result, ~"?")),
            shown(Step),
            shown(maps:get(~"error", Result, ~"?"))
        ])
    ];
failure(#{~"error" := Error}) ->
    [io_lib:format("~s", [shown(Error)])];
failure(#{}) ->
    [];
failure(_) ->
    ["a run that is not an object"].

shown(Value) when is_integer(Value) -> integer_to_list(Value);
shown(true) ->
    "true";
shown(false) ->
    "false";
shown(Value) when is_binary(Value) ->
    [printable(Byte) || <<Byte>> <= binary:part(Value, 0, min(200, byte_size(Value)))];
shown(_) ->
    "?".

printable(Byte) when Byte >= 32, Byte < 127 -> Byte;
printable(_) -> $?.
