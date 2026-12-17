-module(fuin_harness_runs).
-moduledoc """
Whether the runs the test runner reports are the ones a scenario file asks
for, and whether they passed.

A scenario runs for each suite, with the handshake in the open and encrypted,
and for each way to hand its members to the clients. So the number of runs is
known before the runner says anything, and so is the number of them that have
both clients in the group. A runner that ran nothing, ran the same pairing
twice or paired nothing does not pass.

A run is someone else's only when there is more than one client, every member
of the scenario is in it and none of them is fuin. Anything else is ours, and
ours must pass.
""".

-export([check/4]).

-export_type([verdict/0]).

-type verdict() :: #{
    runs := non_neg_integer(),
    mixed := non_neg_integer(),
    failures := [iodata()],
    notes := [iodata()]
}.

-spec check(term(), term(), pos_integer(), pos_integer()) -> verdict().
check(Scripts, Results, Suites, Clients) when
    is_map(Scripts), map_size(Scripts) > 0, is_map(Results)
->
    Checked = [
        checked(Script, Steps, maps:get(Script, Results, none), Suites, Clients)
     || {Script, Steps} <- lists:sort(maps:to_list(Scripts))
    ],
    #{
        runs => lists:sum([Runs || #{runs := Runs} <- Checked]),
        mixed => lists:sum([Mixed || #{mixed := Mixed} <- Checked]),
        failures => [Failure || #{failures := Failures} <- Checked, Failure <- Failures],
        notes => [Note || #{notes := Notes} <- Checked, Note <- Notes]
    };
check(_, _, _, _) ->
    #{runs => 0, mixed => 0, failures => ["no scenarios, or no runs"], notes => []}.

-spec checked(term(), term(), term(), pos_integer(), pos_integer()) -> verdict().
checked(Script, Steps, Results, Suites, Clients) when is_list(Steps), is_list(Results) ->
    Members = members(Steps),
    Ways = power(Clients, Members),
    Runs = 2 * Suites * Ways,
    Mixed = 2 * Suites * (Ways - Clients),
    Seen = [{kind(Result, Members, Clients), failure(Result)} || Result <- Results],
    Different = length(
        lists:usort([
            {Suite, Encrypted, Actors}
         || #{~"cipher_suite" := Suite, ~"encrypt_flag" := Encrypted, ~"actors" := Actors} <-
                Results,
            is_map(Actors),
            map_size(Actors) =:= Members
        ])
    ),
    Both = length([mixed || {mixed, _} <- Seen]),
    Counts = [
        io_lib:format(
            "~s: ~b runs, ~b of them different and ~b with both clients, not ~b, ~b and ~b",
            [shown(Script), length(Results), Different, Both, Runs, Runs, Mixed]
        )
     || {length(Results), Different, Both} =/= {Runs, Runs, Mixed}
    ],
    #{
        runs => Runs,
        mixed => Mixed,
        failures => Counts ++
            [named(Script, Failure) || {Kind, [Failure]} <- Seen, Kind =/= theirs],
        notes => [named(Script, Failure) || {theirs, [Failure]} <- Seen]
    };
checked(Script, _, _, _, _) ->
    #{runs => 0, mixed => 0, failures => [named(Script, "no list of runs")], notes => []}.

named(Script, Failure) ->
    [shown(Script), ": ", Failure].

%% As the runner counts them, for the steps the scenario files here have: who
%% acts in a step, and who a group is created with. A count that is off fails.
members(Steps) ->
    length(lists:usort(lists:append([acting(Step) || Step <- Steps]))).

acting(#{~"actor" := Actor, ~"action" := ~"createGroup"} = Step) ->
    case maps:get(~"members", Step, []) of
        Members when is_list(Members) -> [Actor | Members];
        _ -> [Actor]
    end;
acting(#{~"actor" := Actor}) ->
    [Actor];
acting(_) ->
    [].

power(_, 0) -> 1;
power(Base, Times) -> Base * power(Base, Times - 1).

kind(#{~"actors" := Actors}, Members, Clients) when
    Clients > 1, is_map(Actors), map_size(Actors) =:= Members
->
    Names = lists:usort(maps:values(Actors)),
    case {Names, lists:member(~"fuin", Names)} of
        {[~"fuin"], _} -> ours;
        {_, true} -> mixed;
        {_, false} -> theirs
    end;
kind(_, _, _) ->
    ours.

failure(#{~"failed_step" := Step} = Result) ->
    [
        io_lib:format("suite ~s, encrypted handshake ~s, ~sstep ~s: ~s", [
            shown(maps:get(~"cipher_suite", Result, none)),
            shown(maps:get(~"encrypt_flag", Result, none)),
            actors(maps:get(~"actors", Result, none)),
            shown(Step),
            shown(maps:get(~"error", Result, none))
        ])
    ];
failure(#{~"error" := Error}) ->
    [shown(Error)];
failure(#{}) ->
    [];
failure(_) ->
    ["a run that is not an object"].

actors(Actors) when is_map(Actors) ->
    [[shown(Actor), $=, shown(Client), $\s] || Actor := Client <- maps:iterator(Actors, ordered)];
actors(_) ->
    [].

%% What the runner and the other client say is not to be trusted with a terminal.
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
