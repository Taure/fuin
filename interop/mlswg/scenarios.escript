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
    Scripts = scripts(Config),
    true = map_size(Scripts) > 0,
    Results = scripts(Result),
    Matrix = {list_to_integer(Suites), list_to_integer(Clients)},
    Checked = [
        checked(Script, Steps, maps:get(Script, Results, []), Matrix)
     || Script := Steps <- maps:iterator(Scripts, ordered)
    ],
    Failures = lists:append([Failures || {_, _, Failures, _} <- Checked]),
    [io:format("  ~s~n", [Failure]) || Failure <- Failures],
    [io:format("  not ours: ~s~n", [Note]) || {_, _, _, Notes} <- Checked, Note <- Notes],
    case Failures of
        [] ->
            io:format("~b scenarios, ~b runs, ~b of them with both clients~n", [
                length(Checked),
                lists:sum([Runs || {Runs, _, _, _} <- Checked]),
                lists:sum([Mixed || {_, Mixed, _, _} <- Checked])
            ]);
        _ ->
            halt(1)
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

%% A scenario runs for each suite, with the handshake in the open and
%% encrypted, and for each way to hand its members to the clients. A run
%% counts as ours unless no member in it is fuin.
checked(Script, Steps, Results, {Suites, Clients}) when is_list(Steps), is_list(Results) ->
    Ways = power(Clients, members(Steps)),
    Runs = 2 * Suites * Ways,
    Mixed = 2 * Suites * (Ways - Clients),
    Kinds = [kind(Result) || Result <- Results],
    Counted = {length(Results), length([mixed || mixed <- Kinds])},
    Failed = [{Kind, Result, failure(Result)} || {Kind, Result} <- lists:zip(Kinds, Results)],
    Counts = [
        io_lib:format("~s: ~b runs and ~b with both clients, not ~b and ~b", [
            shown(Script), length(Results), element(2, Counted), Runs, Mixed
        ])
     || Counted =/= {Runs, Mixed}
    ],
    Ours = [
        io_lib:format("~s: ~s", [shown(Script), Failure])
     || {Kind, _, [Failure]} <- Failed, Kind =/= theirs
    ],
    Theirs = [
        io_lib:format("~s: ~s", [shown(Script), Failure])
     || {theirs, _, [Failure]} <- Failed
    ],
    {Runs, Mixed, Counts ++ Ours, Theirs};
checked(Script, _, _, _) ->
    {0, 0, [io_lib:format("~s: no list of runs", [shown(Script)])], []}.

members(Steps) ->
    length(lists:usort(lists:append([named(Step) || Step <- Steps]))).

named(#{~"actor" := Actor, ~"action" := ~"createGroup"} = Step) ->
    [Actor | maps:get(~"members", Step, [])];
named(#{~"actor" := Actor}) ->
    [Actor];
named(_) ->
    [].

power(_, 0) -> 1;
power(Base, Times) -> Base * power(Base, Times - 1).

kind(#{~"actors" := Actors}) when is_map(Actors) ->
    case lists:usort(maps:values(Actors)) of
        [~"fuin"] ->
            ours;
        Names ->
            case lists:member(~"fuin", Names) of
                true -> mixed;
                false -> theirs
            end
    end;
kind(_) ->
    ours.

failure(#{~"failed_step" := Step} = Result) ->
    [
        io_lib:format("suite ~s, encrypted handshake ~s, ~sstep ~s: ~s", [
            shown(maps:get(~"cipher_suite", Result, ~"?")),
            shown(maps:get(~"encrypt_flag", Result, ~"?")),
            actors(maps:get(~"actors", Result, #{})),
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

actors(Actors) when is_map(Actors) ->
    [[shown(Actor), $=, shown(Client), $\s] || Actor := Client <- maps:iterator(Actors, ordered)];
actors(_) ->
    [].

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
