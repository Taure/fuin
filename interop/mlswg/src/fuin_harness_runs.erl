-module(fuin_harness_runs).
-moduledoc """
Whether the runs the test runner reports are the ones a scenario file asks
for, and whether they went as they should.

A scenario runs for each suite, with the handshake in the open and encrypted,
and for each way to hand its members to the clients. So the number of runs is
known before the runner says anything, and so is the number of them that have
both clients in the group. A runner that ran nothing, ran the same pairing
twice or paired nothing does not pass.

A scenario of hundreds of members cannot run every way. The runner draws one
way for each suite and each handshake, and with two clients every such run
has both in the group: that one client gets every member by chance does not
happen, so a run where it did is a failure.

A run must pass, with one exception. A scenario may name members who do what
fuin refuses to do, each with the step at which it does it. A run in which
fuin is one of them must end with that refusal, at the first such step, and
nothing else. One in which it is none of them must pass.

The runner ends with 1 if any run stopped and with 0 if none did. Anything
else is a failure too.
""".

-export([check/3]).

-export_type([asked/0, verdict/0]).

-doc """
What was asked of the runner and how it ended. `refused` has, for a scenario,
the members who must not be fuin for it to pass, each with the step at which
fuin refuses. `ways` is `drawn` when the runner hands the members out one
way of its choosing, and `all`, or left out, when it does so every way.
""".
-type asked() :: #{
    suites := pos_integer(),
    clients := pos_integer(),
    code := integer(),
    refused := #{binary() => [{binary(), non_neg_integer()}]},
    ways => all | drawn
}.

-type verdict() :: #{
    runs := non_neg_integer(),
    mixed := non_neg_integer(),
    refused := non_neg_integer(),
    stopped := non_neg_integer(),
    failures := [iodata()]
}.

-define(REFUSAL, ~"rpc error: code = InvalidArgument desc = psk").

%% Past this many members a failed run is told by how many each client got.
-define(NAMED, 16).

-spec check(term(), term(), asked()) -> verdict().
check(Scripts, Results, #{code := Code} = Asked) when
    is_map(Scripts), map_size(Scripts) > 0, is_map(Results)
->
    Checked = [
        checked(Script, Steps, maps:get(Script, Results, none), Asked)
     || {Script, Steps} <- lists:sort(maps:to_list(Scripts))
    ],
    Stopped = lists:sum([Each || #{stopped := Each} <- Checked]),
    Ended =
        case Stopped of
            0 -> 0;
            _ -> 1
        end,
    #{
        runs => lists:sum([Runs || #{runs := Runs} <- Checked]),
        mixed => lists:sum([Mixed || #{mixed := Mixed} <- Checked]),
        refused => lists:sum([Refused || #{refused := Refused} <- Checked]),
        stopped => Stopped,
        failures =>
            [Failure || #{failures := Failures} <- Checked, Failure <- Failures] ++
            [
                io_lib:format("the runner ended with ~b, not ~b", [Code, Ended])
             || Code =/= Ended
            ]
    };
check(_, _, _) ->
    #{
        runs => 0,
        mixed => 0,
        refused => 0,
        stopped => 0,
        failures => ["no scenarios, or no runs"]
    }.

-spec checked(term(), term(), term(), asked()) -> verdict().
checked(Script, Steps, Results, Asked) when is_list(Steps), is_list(Results) ->
    #{suites := Suites, clients := Clients, refused := Refused} = Asked,
    Refusing = maps:get(Script, Refused, []),
    Members = members(Steps),
    {Runs, Mixed} = due_runs(maps:get(ways, Asked, all), Suites, Clients, Members),
    Kinds = [kind(Result, Members, Clients) || Result <- Results],
    Ends = [ended(Result, Members, Refusing) || Result <- Results],
    Different = length(
        lists:usort([
            {Suite, Encrypted, Actors}
         || #{~"cipher_suite" := Suite, ~"encrypt_flag" := Encrypted, ~"actors" := Actors} <-
                Results,
            is_map(Actors),
            map_size(Actors) =:= Members
        ])
    ),
    Both = length([mixed || mixed <- Kinds]),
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
        refused => length([refused || refused <- Ends]),
        stopped => length([Result || Result <- Results, stopped(Result)]),
        failures => Counts ++
            [
                named(Script, [theirs(Kind), Failure])
             || {Kind, {failed, Failure}} <- lists:zip(Kinds, Ends)
            ]
    };
checked(Script, _, _, _) ->
    #{
        runs => 0,
        mixed => 0,
        refused => 0,
        stopped => 0,
        failures => [named(Script, "no list of runs")]
    }.

theirs(theirs) -> "no member is fuin, ";
theirs(_) -> "".

%% How a run ended, held against how it should have.
ended(Result, Members, Refusing) ->
    case {due(Result, Members, Refusing), stopped(Result)} of
        {[], false} ->
            passed;
        {[Step | _], true} when
            map_get(~"failed_step", Result) =:= Step, map_get(~"error", Result) =:= ?REFUSAL
        ->
            refused;
        {[_ | _], false} ->
            {failed, [described(Result), "passed, and fuin refuses a part of it"]};
        {_, true} ->
            {failed, [described(Result), failure(Result)]}
    end.

%% The steps at which fuin does what it refuses to do, the first of them
%% first. A run that does not name every member is held to passing.
due(#{~"actors" := Actors}, Members, Refusing) when is_map(Actors), map_size(Actors) =:= Members ->
    lists:sort([Step || {Actor, Step} <- Refusing, maps:get(Actor, Actors, none) =:= ~"fuin"]);
due(_, _, _) ->
    [].

stopped(#{~"failed_step" := _}) -> true;
stopped(#{~"error" := _}) -> true;
stopped(#{}) -> false;
stopped(_) -> true.

named(Script, Failure) ->
    [shown(Script), ": ", Failure].

%% As the runner counts them, for the steps the scenario files here have: who
%% acts in a step, who a group is created with, and who comes into one by a
%% commit of its own. A count that is off fails.
members(Steps) ->
    length(lists:usort(lists:append([acting(Step) || Step <- Steps]))).

acting(#{~"actor" := Actor, ~"action" := ~"createGroup"} = Step) ->
    case maps:get(~"members", Step, []) of
        Members when is_list(Members) -> [Actor | Members];
        _ -> [Actor]
    end;
acting(#{~"actor" := Actor, ~"action" := ~"externalJoin", ~"joiner" := Joiner}) ->
    [Actor, Joiner];
acting(#{~"actor" := Actor}) ->
    [Actor];
acting(_) ->
    [].

%% The runs to expect, and those of them with both clients in the group.
due_runs(all, Suites, Clients, Members) ->
    Ways = power(Clients, Members),
    {2 * Suites * Ways, 2 * Suites * (Ways - Clients)};
due_runs(drawn, Suites, 1, _) ->
    {2 * Suites, 0};
due_runs(drawn, Suites, _, _) ->
    {2 * Suites, 2 * Suites}.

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

described(#{} = Result) ->
    io_lib:format("suite ~s, encrypted handshake ~s, ~s", [
        shown(maps:get(~"cipher_suite", Result, none)),
        shown(maps:get(~"encrypt_flag", Result, none)),
        actors(maps:get(~"actors", Result, none))
    ]);
described(_) ->
    "".

failure(#{~"failed_step" := Step} = Result) ->
    io_lib:format("step ~s: ~s", [shown(Step), shown(maps:get(~"error", Result, none))]);
failure(#{~"error" := Error}) ->
    shown(Error);
failure(_) ->
    "a run that is not an object".

actors(Actors) when is_map(Actors), map_size(Actors) > ?NAMED ->
    [
        io_lib:format("~b members to ~s ", [
            length([Actor || Actor := Given <- Actors, Given =:= Client]), shown(Client)
        ])
     || Client <- lists:usort(maps:values(Actors))
    ];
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
