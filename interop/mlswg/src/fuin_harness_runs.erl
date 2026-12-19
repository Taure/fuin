-module(fuin_harness_runs).
-moduledoc """
Whether the runs the test runner reports are the ones a scenario file asks
for, and whether they went as they should.

A scenario runs for each suite, with the handshake in the open and encrypted,
and for each way to hand its members to the clients. So the number of runs is
known before the runner says anything, and so is the number of them that have
both clients in the group. A runner that ran nothing, ran the same pairing
twice or paired nothing does not pass. Nor does one whose runs are on a suite
it was not asked for, or not as many on each suite as there must be.

A scenario of hundreds of members cannot run every way. The runner draws one
way for each suite and each handshake, so what tells two runs apart is the
suite and the handshake, not who got which member. With two clients every
such run has both in the group: that one client gets every member by chance
does not happen, so a run where it did is a failure. That holds for many
members only, and a scenario of fewer than 64 is not one to draw.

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
What was asked of the runner and how it ended. `suites` are the suites it
was asked to run on. `refused` has, for a scenario, the members who must not
be fuin for it to pass, each with the step at which fuin refuses. `ways` is
`drawn` when the runner hands the members out one way of its choosing, and
`all`, or left out, when it does so every way.
""".
-type asked() :: #{
    suites := [pos_integer(), ...],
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

%% Past this many members a failed run is told by how many each client got,
%% for the first few clients.
-define(NAMED, 16).
-define(CLIENTS, 4).

%% The fewest members a scenario has for the runner to draw who gets which.
-define(DRAWN, 64).

-spec check(term(), term(), asked()) -> verdict().
check(Scripts, Results, #{code := Code, suites := [_ | _]} = Asked) when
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
    Ways = maps:get(ways, Asked, all),
    {Runs, Mixed} = expected(Ways, length(Suites), Clients, Members),
    Kinds = [kind(Result, Members, Clients) || Result <- Results],
    Ends = [ended(Result, Members, Refusing) || Result <- Results],
    Different = length(
        lists:usort([
            pairing(Ways, Suite, Encrypted, Actors)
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
        failures => [
            named(Script, io_lib:format("~b members are too few to draw", [Members]))
         || Ways =:= drawn, Members < ?DRAWN
        ] ++ Counts ++ spread(Script, Suites, Results, Runs div length(Suites)) ++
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

%% Each suite asked for has its share of the runs, and no run is on another.
%% The other suites make one line however many they are: the runner could
%% name a suite of its own for every run.
spread(Script, Suites, Results, Share) ->
    Told = [maps:get(~"cipher_suite", Result, none) || Result <- Results, is_map(Result)],
    strays(Script, [Suite || Suite <- lists:uniq(Told), not lists:member(Suite, Suites)]) ++
        [
            named(
                Script,
                io_lib:format("~b runs on suite ~b, not ~b", [count(Suite, Told), Suite, Share])
            )
         || Suite <- Suites, count(Suite, Told) =/= Share
        ].

strays(_, []) ->
    [];
strays(Script, [First | Rest]) ->
    [
        named(Script, [
            io_lib:format("a run on suite ~s, which was not asked for", [shown(First)]),
            [io_lib:format(", and on ~b more such", [length(Rest)]) || Rest =/= []]
        ])
    ].

count(Suite, Told) ->
    length([Suite || Each <- Told, Each =:= Suite]).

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
%% acts in a step, who a group is created with, who comes into one by a
%% commit of its own, who asks to be added, and who is listed to propose from
%% outside. A count that is off fails.
members(Steps) ->
    length(lists:usort(lists:append([acting(Step) || Step <- Steps]))).

acting(#{~"actor" := Actor, ~"action" := ~"createGroup"} = Step) ->
    case maps:get(~"members", Step, []) of
        Members when is_list(Members) -> [Actor | Members];
        _ -> [Actor]
    end;
acting(#{~"actor" := Actor, ~"action" := Action, ~"joiner" := Joiner}) when
    Action =:= ~"externalJoin"; Action =:= ~"newMemberAddProposal"
->
    [Actor, Joiner];
acting(#{~"actor" := Actor, ~"action" := ~"addExternalSigner", ~"signer" := Signer}) ->
    [Actor, Signer];
acting(#{~"actor" := Actor}) ->
    [Actor];
acting(_) ->
    [].

%% The runs to expect, and those of them with both clients in the group.
expected(all, Suites, Clients, Members) ->
    Total = power(Clients, Members),
    {2 * Suites * Total, 2 * Suites * (Total - Clients)};
expected(drawn, Suites, 1, _) ->
    {2 * Suites, 0};
expected(drawn, Suites, _, _) ->
    {2 * Suites, 2 * Suites}.

%% What no two runs may share.
pairing(all, Suite, Encrypted, Actors) -> {Suite, Encrypted, Actors};
pairing(drawn, Suite, Encrypted, _) -> {Suite, Encrypted}.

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
    Counts = lists:sort(maps:to_list(tally(maps:values(Actors), #{}))),
    [
        io_lib:format("~b members to ~s ", [Count, shown(Client)])
     || {Client, Count} <- lists:sublist(Counts, ?CLIENTS)
    ] ++
        [
            io_lib:format("and ~b more clients ", [length(Counts) - ?CLIENTS])
         || length(Counts) > ?CLIENTS
        ];
actors(Actors) when is_map(Actors) ->
    [[shown(Actor), $=, shown(Client), $\s] || Actor := Client <- maps:iterator(Actors, ordered)];
actors(_) ->
    [].

tally([], Counts) -> Counts;
tally([Client | Rest], Counts) -> tally(Rest, Counts#{Client => maps:get(Client, Counts, 0) + 1}).

%% What the runner and the other client say is not to be trusted with a terminal.
shown(Value) when is_integer(Value), Value > -(1 bsl 64), Value < 1 bsl 64 ->
    integer_to_list(Value);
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
