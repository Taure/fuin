-module(fuin_vectors).

-export([load/1, int/2, hex/2, text/2, list/2, map/2, suite/1, trace/3, bare/3]).

-spec load(string()) -> [json:decode_value()].
load(Name) ->
    Dir = os:getenv("FUIN_VECTORS", ".vectors"),
    Path = filename:join(Dir, Name ++ ".json"),
    case file:read_file(Path) of
        {ok, Json} ->
            case json:decode(Json) of
                [_ | _] = Vectors -> Vectors
            end;
        {error, Reason} ->
            error({no_vectors, Path, Reason, "run scripts/vectors.sh"})
    end.

-spec int(json:decode_value(), binary()) -> integer().
int(Vector, Key) ->
    case field(Vector, Key) of
        N when is_integer(N) -> N
    end.

-spec hex(json:decode_value(), binary()) -> binary().
hex(Vector, Key) ->
    case field(Vector, Key) of
        Hex when is_binary(Hex) -> binary:decode_hex(Hex)
    end.

-spec text(json:decode_value(), binary()) -> binary().
text(Vector, Key) ->
    case field(Vector, Key) of
        Text when is_binary(Text) -> Text
    end.

-spec map(json:decode_value(), binary()) -> #{binary() => json:decode_value()}.
map(Vector, Key) ->
    case field(Vector, Key) of
        Map when is_map(Map) -> Map
    end.

-spec suite(json:decode_value()) -> fuin_suite:t().
suite(Vector) ->
    {ok, Suite} = fuin_suite:find(int(Vector, ~"cipher_suite")),
    Suite.

-spec list(json:decode_value(), binary()) -> [json:decode_value()].
list(Vector, Key) ->
    case field(Vector, Key) of
        List when is_list(List) -> List
    end.

field(Vector, Key) when is_map(Vector) ->
    maps:get(Key, Vector).

-doc """
Calls a function that must fail and returns the failure with its stack trace
printed, so a test can check that no argument reached it.
""".
-spec trace(module(), atom(), [term()]) -> {term(), binary()}.
trace(Module, Function, Args) ->
    try apply(Module, Function, Args) of
        Value -> error({should_fail, Value})
    catch
        error:Reason:Stack ->
            {Reason, iolist_to_binary(io_lib:format("~0p ~0p", [Reason, Stack]))}
    end.

-doc """
Calls a function that must fail and returns the reason, after checking that
no frame of the stack trace carries arguments.
""".
-spec bare(module(), atom(), [term()]) -> term().
bare(Module, Function, Args) ->
    try apply(Module, Function, Args) of
        Value -> error({should_fail, Value})
    catch
        error:Reason:Stack ->
            [] = [Frame || {_, _, Arity, _} = Frame <- Stack, not is_integer(Arity)],
            Reason
    end.
