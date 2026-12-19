-module(fuin_cost_tests).
-moduledoc """
What a group costs as it grows: the time of each call and the size of what
it makes, for a group whose members were all added by one commit. That is the
worst a tree gets: no parent has a key yet, so a commit with a path encrypts
to every leaf.

`FUIN_COST_LEAVES` and `FUIN_COST_SUITES` are lists with commas, such as
`128,1024` and `1,2`. With `FUIN_COST_LEAVES` set the run prints a line for
each measure. Without it a group of eight runs on suite 1 and nothing is
printed, so that `rebar3 eunit` stays quick. The numbers in `guides/costs.md`
are from here.
""".

-include_lib("eunit/include/eunit.hrl").

cost_test_() ->
    [
        {timeout, 86400,
            {lists:flatten(io_lib:format("~b ~b", [Id, Leaves])), fun() -> cost(Id, Leaves) end}}
     || Id <- numbers("FUIN_COST_SUITES", [1]),
        Leaves <- numbers("FUIN_COST_LEAVES", [8])
    ].

numbers(Name, Default) ->
    case os:getenv(Name) of
        false ->
            Default;
        Value ->
            Plain = binary:replace(list_to_binary(Value), ~" ", <<>>, [global]),
            [binary_to_integer(Each) || Each <- binary:split(Plain, ~",", [global])]
    end.

cost(Id, Leaves) ->
    true = Leaves >= 3,
    {ok, Suite} = fuin_suite:find(Id),
    %% The limit is on the leaves of the tree, which come in powers of two.
    Limits = #{max_leaves => 2 * Leaves, max_proposals => Leaves + 1},
    Start = erlang:monotonic_time(microsecond),
    Members = members(Suite, Leaves),
    Made = erlang:monotonic_time(microsecond) - Start,
    [{KeyPackage, Private} | Others] = Members,
    {Last, LastPrivate} = last(Members),
    told(
        Id,
        Leaves,
        "key package, each",
        Made div Leaves,
        byte_size(fuin_encode:key_package(KeyPackage))
    ),
    {ok, Alone} = fuin_group:create(Suite, ~"group", KeyPackage, Private, Limits),
    {Added, {ok, #{commit := First, welcome := {welcome, _} = Welcome}, Staged}} = timed(fun() ->
        fuin_group:commit(Alone, #{proposals => [{add, Each} || {Each, _} <- Others]})
    end),
    told(Id, Leaves, "commit that adds all", Added, sized(First)),
    {ok, A1} = fuin_group:merge(Staged),
    Bytes = fuin_encode:message(Welcome),
    {Read, {ok, {welcome, Sealed}}} = timed(fun() -> fuin_decode:message(Bytes) end),
    told(Id, Leaves, "Welcome, read", Read, byte_size(Bytes)),
    {Joined, {ok, B1}} = timed(fun() ->
        fuin_group:join(Sealed, Last, LastPrivate, Limits)
    end),
    told(Id, Leaves, "join", Joined, stored(B1)),
    {Sent, {ok, Message, A2}} = timed(fun() -> fuin_group:seal(A1, ~"hello", #{}) end),
    told(Id, Leaves, "seal", Sent, sized(Message)),
    {Opened, {ok, {application, 0, ~"hello"}, B2}} = timed(fun() ->
        fuin_group:handle(B1, wire(Message), #{})
    end),
    told(Id, Leaves, "open", Opened),
    {Pathed, {ok, #{commit := Commit}, Staged2}} = timed(fun() -> fuin_group:commit(A2, #{}) end),
    told(Id, Leaves, "commit with a path, first", Pathed, sized(Commit)),
    {ok, A3} = fuin_group:merge(Staged2),
    {Taken, {ok, {commit, 0}, B3}} = timed(fun() -> fuin_group:handle(B2, wire(Commit), #{}) end),
    told(Id, Leaves, "take the first", Taken, stored(B3)),
    {Again, {ok, #{commit := Commit2}, Staged3}} = timed(fun() -> fuin_group:commit(B3, #{}) end),
    told(Id, Leaves, "commit with a path, second", Again, sized(Commit2)),
    {ok, B4} = fuin_group:merge(Staged3),
    Sender = Leaves - 1,
    {Taken2, {ok, {commit, Sender}, A4}} = timed(fun() ->
        fuin_group:handle(A3, wire(Commit2), #{})
    end),
    told(Id, Leaves, "take the second", Taken2, stored(A4)),
    {Removed, {ok, #{commit := Commit3}, Staged4}} = timed(fun() ->
        fuin_group:commit(A4, #{proposals => [{remove, 1}], path => true})
    end),
    told(Id, Leaves, "commit that removes one", Removed, sized(Commit3)),
    {ok, A5} = fuin_group:merge(Staged4),
    {Taken3, {ok, {commit, 0}, _}} = timed(fun() -> fuin_group:handle(B4, wire(Commit3), #{}) end),
    told(Id, Leaves, "take the removal", Taken3),
    {Told, Info} = timed(fun() -> fuin_group:group_info(A5, #{}) end),
    told(Id, Leaves, "GroupInfo", Told, sized(Info)),
    {group_info, Signed} = wire(Info),
    [{Other, OthersPrivate}] = members(Suite, 1),
    {Entered, {ok, _, _}} = timed(fun() ->
        fuin_group:enter(Signed, Other, OthersPrivate, Limits)
    end),
    told(Id, Leaves, "enter", Entered).

-spec members(fuin_suite:t(), pos_integer()) ->
    [{fuin_wire:key_package(), fuin_key_package:private()}].
members(Suite, Count) ->
    [
        fuin_key_package:new(
            Suite, fuin_suite:key_pair(Suite), integer_to_binary(Each), {0, 1 bsl 40}
        )
     || Each <- lists:seq(1, Count)
    ].

-spec timed(fun(() -> Result)) -> {integer(), Result}.
timed(Run) ->
    Start = erlang:monotonic_time(microsecond),
    Result = Run(),
    {erlang:monotonic_time(microsecond) - Start, Result}.

%% `lists:last/1` with the type of what is in the list.
-spec last([Each]) -> Each.
last([Only]) -> Only;
last([_ | Rest]) -> last(Rest).

wire(Message) ->
    {ok, Decoded} = fuin_decode:message(fuin_encode:message(Message)),
    Decoded.

sized(Message) ->
    byte_size(fuin_encode:message(Message)).

%% What a caller who stores the group writes down.
stored(Group) ->
    byte_size(term_to_binary(Group)).

told(Id, Leaves, What, Micros) ->
    printed("cost ~b ~b ~s | ~.1f ms~n", [Id, Leaves, What, Micros / 1000]).

told(Id, Leaves, What, Micros, Bytes) ->
    printed("cost ~b ~b ~s | ~.1f ms | ~b bytes~n", [Id, Leaves, What, Micros / 1000, Bytes]).

printed(Format, Values) ->
    case os:getenv("FUIN_COST_LEAVES") of
        false -> ok;
        _ -> io:format(user, Format, Values)
    end.
