-module(fuin_harness_server).
-moduledoc """
Owns every group the harness holds, so that a group term has one owner and
two calls on one group cannot both send from it.
""".
-behaviour(gen_server).

-export([start_link/0, call/2]).
-export([init/1, handle_call/3, handle_cast/2, format_status/1]).

-define(TIMEOUT, 110000).

start_link() ->
    gen_server:start_link({local, ?MODULE}, ?MODULE, [], []).

-spec call(atom(), map()) -> fuin_harness_mls:answer().
call(Name, Request) ->
    gen_server:call(?MODULE, {Name, Request}, ?TIMEOUT).

init([]) ->
    {ok, fuin_harness_mls:new()}.

handle_call({Name, Request}, _From, Items) ->
    {Answer, Items1} = fuin_harness_mls:call(Name, Request, Items),
    {reply, Answer, Items1}.

handle_cast(_Message, Items) ->
    {noreply, Items}.

format_status(Status) ->
    maps:map(fun hidden/2, Status).

hidden(reason, Reason) when is_atom(Reason) -> Reason;
hidden(_, _) -> hidden.
