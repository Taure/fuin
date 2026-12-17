-module(fuin_harness_server).
-moduledoc """
Owns every group the harness holds, so that a group term has one owner and
two calls on one group cannot both send from it.

The state is all secrets. `format_status/1` keeps it out of a status report,
but not out of a stack trace, so no callback here may fail with the state as
an argument: each has a clause for anything. The process is `sensitive`, so
a crash report does not print the calls that wait in its queue.
""".
-behaviour(gen_server).

-export([start_link/0, call/2]).
-export([init/1, handle_call/3, handle_cast/2, code_change/3, format_status/1]).

-define(TIMEOUT, 110000).

-spec start_link() -> gen_server:start_ret().
start_link() ->
    gen_server:start_link({local, ?MODULE}, ?MODULE, [], []).

-spec call(atom(), map()) -> fuin_harness_mls:answer().
call(Name, Request) ->
    try gen_server:call(?MODULE, {Name, Request}, ?TIMEOUT) of
        {ok, Response} when is_map(Response) -> {ok, Response};
        {error, Reason} when is_atom(Reason) -> {error, Reason};
        {crash, Where} when is_binary(Where) -> {crash, Where};
        _ -> {crash, ~"reply"}
    catch
        exit:{Reason, {gen_server, call, _}} when is_atom(Reason) ->
            {crash, atom_to_binary(Reason)};
        exit:_ ->
            {crash, ~"call"}
    end.

init([]) ->
    process_flag(sensitive, true),
    {ok, fuin_harness_mls:new()}.

handle_call({Name, Request}, _From, Items) ->
    {Answer, Items1} = fuin_harness_mls:call(Name, Request, Items),
    {reply, Answer, Items1};
handle_call(_, _From, Items) ->
    {reply, {error, unknown_call}, Items}.

handle_cast(_Message, Items) ->
    {noreply, Items}.

code_change(_Old, Items, _Extra) ->
    {ok, Items}.

format_status(Status) ->
    maps:map(fun hidden/2, Status).

hidden(reason, Reason) when is_atom(Reason) -> Reason;
hidden(log, _) -> [];
hidden(_, _) -> hidden.
