-module(fuin_codec_tests).

-include_lib("eunit/include/eunit.hrl").

header_test_() ->
    [
        {integer_to_list(fuin_vectors:int(V, ~"length")), ?_test(header(V))}
     || V <- fuin_vectors:load("deserialization")
    ].

header(V) ->
    Header = fuin_vectors:hex(V, ~"vlbytes_header"),
    Length = fuin_vectors:int(V, ~"length"),
    ?assertEqual({ok, Length, <<>>}, fuin_codec:decode_varint(Header)),
    ?assertEqual(Header, fuin_codec:encode_varint(Length)).

rest_test() ->
    ?assertEqual({ok, 37, <<1, 2>>}, fuin_codec:decode_varint(<<16#25, 1, 2>>)),
    ?assertEqual({ok, 15293, <<9>>}, fuin_codec:decode_varint(<<16#7b, 16#bd, 9>>)),
    ?assertEqual(
        {ok, 494878333, <<9>>},
        fuin_codec:decode_varint(<<16#9d, 16#7f, 16#3e, 16#7d, 9>>)
    ).

malformed_varint_test_() ->
    [
        ?_assertEqual({error, malformed}, fuin_codec:decode_varint(Bin))
     || Bin <- [
            <<>>,
            <<1:2, 0:6>>,
            <<2:2, 0:6, 0, 0>>,
            <<1:2, 63:14>>,
            <<2:2, 16383:30>>,
            <<3:2, 0:6>>,
            <<3:2, 0:62>>
        ]
    ].

bounds_test() ->
    ?assertEqual(<<0>>, fuin_codec:encode_varint(0)),
    ?assertEqual(<<63>>, fuin_codec:encode_varint(63)),
    ?assertEqual(<<1:2, 64:14>>, fuin_codec:encode_varint(64)),
    ?assertEqual(<<1:2, 16383:14>>, fuin_codec:encode_varint(16383)),
    ?assertEqual(<<2:2, 16384:30>>, fuin_codec:encode_varint(16384)),
    ?assertEqual(<<2:2, 16#3FFFFFFF:30>>, fuin_codec:encode_varint(16#3FFFFFFF)),
    ?assertError(function_clause, fuin_codec:encode_varint(16#40000000)),
    ?assertError(function_clause, fuin_codec:encode_varint(-1)).

vec_test_() ->
    [
        ?_test(vec(Size))
     || Size <- [0, 1, 63, 64, 16383, 16384]
    ].

vec(Size) ->
    Bytes = binary:copy(<<16#a5>>, Size),
    Encoded = fuin_codec:encode_vec(Bytes),
    ?assertEqual(
        byte_size(fuin_codec:encode_varint(Size)) + Size,
        byte_size(Encoded)
    ),
    ?assertEqual({ok, Bytes, <<>>}, fuin_codec:decode_vec(Encoded)),
    ?assertEqual({ok, Bytes, <<7>>}, fuin_codec:decode_vec(<<Encoded/binary, 7>>)).

malformed_vec_test_() ->
    [
        ?_assertEqual({error, malformed}, fuin_codec:decode_vec(Bin))
     || Bin <- [
            <<>>,
            <<1>>,
            <<3, 1, 2>>,
            <<1:2, 64:14, 0:(63 * 8)>>,
            <<1:2, 2:14, 1, 2>>,
            <<3:2, 0:6>>
        ]
    ].

not_binary_test() ->
    try apply(fuin_codec, encode_vec, [[~"secret"]]) of
        _ -> error(should_fail)
    catch
        error:badarg:Stack ->
            ?assertEqual(nomatch, re:run(io_lib:format("~p", [Stack]), "secret"))
    end.
