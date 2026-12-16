-module(fuin_vectors).

-export([load/1]).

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
