-module(fuin_harness_sup).
-behaviour(supervisor).

-export([start_link/0]).
-export([init/1]).

-spec start_link() -> supervisor:startlink_ret().
start_link() ->
    supervisor:start_link({local, ?MODULE}, ?MODULE, []).

init([]) ->
    {ok, Port} = application:get_env(fuin_harness, port),
    {ok, Ip} = application:get_env(fuin_harness, ip),
    Grpc = #{
        service_protos => [mls_client_pb],
        services => #{'mls_client.MLSClient' => fuin_harness_client}
    },
    Listen = #{port => Port, ip => Ip},
    Children = [
        #{id => fuin_harness_server, start => {fuin_harness_server, start_link, []}},
        grpcbox:server_child_spec(#{}, Grpc, Listen, #{size => 4}, #{})
    ],
    {ok, {#{strategy => one_for_one}, Children}}.
