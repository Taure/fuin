-module(fuin_harness_server_tests).

-include_lib("eunit/include/eunit.hrl").

status_test() ->
    Status = #{
        state => secret,
        message => {'$gen_call', from, {store_psk, #{psk_secret => ~"secret"}}},
        reason => function_clause,
        log => [secret]
    },
    ?assertEqual(
        #{state => hidden, message => hidden, reason => function_clause, log => []},
        fuin_harness_server:format_status(Status)
    ),
    ?assertEqual(
        #{reason => hidden},
        fuin_harness_server:format_status(#{reason => {badmatch, secret}})
    ).

server_test_() ->
    {setup, fun started/0, fun stopped/1, [
        ?_assertEqual({ok, #{name => ~"fuin"}}, fuin_harness_server:call(name, #{})),
        ?_assertEqual({error, unknown_id}, fuin_harness_server:call(state_auth, #{state_id => 9})),
        ?_assertEqual({error, unknown_call}, gen_server:call(fuin_harness_server, anything)),
        ?_assertEqual({crash, ~"error in fuin_harness_mls:done/3"}, crashed()),
        ?_assertEqual({messages, []}, waiting()),
        ?_assertEqual({ok, items}, fuin_harness_server:code_change(old, items, extra)),
        ?_assert(is_process_alive(server()))
    ]}.

stopped_test() ->
    ?assertEqual({crash, ~"noproc"}, fuin_harness_server:call(name, #{})).

client_test_() ->
    {setup, fun started/0, fun stopped/1, [
        ?_assertMatch({ok, #{name := ~"fuin"}, _}, fuin_harness_client:name(ctx:new(), #{})),
        ?_assertThrow(
            {grpc_error, {~"5", ~"unknown_id"}},
            fuin_harness_client:state_auth(ctx:new(), #{state_id => 1})
        ),
        ?_assertThrow(
            {grpc_error, {~"3", ~"unsupported"}},
            fuin_harness_client:create_key_package(ctx:new(), #{
                cipher_suite => 8, identity => ~"a"
            })
        ),
        ?_assertThrow(
            {grpc_error, {~"13", ~"error in fuin_harness_mls:done/3"}},
            fuin_harness_client:create_group(ctx:new(), #{})
        ),
        ?_assertThrow(
            {grpc_error, {~"12", ~"fuin refuses external commits, see ADR 0003"}},
            fuin_harness_client:external_join(ctx:new(), #{})
        )
    ]}.

waiting() ->
    Pid = server(),
    ok = sys:suspend(Pid),
    Pid ! secret,
    Messages = erlang:process_info(Pid, messages),
    ok = sys:resume(Pid),
    Messages.

crashed() ->
    fuin_harness_server:call(create_group, #{}).

server() ->
    case whereis(fuin_harness_server) of
        Pid when is_pid(Pid) -> Pid
    end.

started() ->
    {ok, Pid} = fuin_harness_server:start_link(),
    Pid.

stopped(Pid) ->
    unlink(Pid),
    gen_server:stop(Pid).
