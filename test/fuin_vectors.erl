-module(fuin_vectors).

-export([load/1, int/2, hex/2, list/2]).

-spec load(string()) -> [json:decode_value()].
load(Name) ->
    Dir = os:getenv("FUIN_VECTORS", ".vectors"),
    Path = filename:join(Dir, Name ++ ".json"),
    case file:read_file(Path) of
        {ok, Json} ->
            case json:decode(Json) of
                Vectors when is_list(Vectors) -> Vectors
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

-spec list(json:decode_value(), binary()) -> [json:decode_value()].
list(Vector, Key) ->
    case field(Vector, Key) of
        List when is_list(List) -> List
    end.

field(Vector, Key) when is_map(Vector) ->
    maps:get(Key, Vector).
