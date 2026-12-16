-module(fuin_codec).
-moduledoc """
Variable-size vector length headers, RFC 9420 section 2.1.2.

A length is written in 1, 2 or 4 bytes. The two high bits of the first byte
say which. A length must be written in the fewest bytes that hold it, and a
longer encoding is rejected when read.
""".

-export([encode_varint/1, decode_varint/1, encode_vec/1, decode_vec/1]).

-export_type([malformed/0]).

-type malformed() :: {error, malformed}.

-spec encode_varint(0..16#3FFFFFFF) -> binary().
encode_varint(N) when N >= 0 -> varint(N).

varint(N) when N < 64 -> <<0:2, N:6>>;
varint(N) when N < 16384 -> <<1:2, N:14>>;
varint(N) when N < 16#40000000 -> <<2:2, N:30>>.

-spec decode_varint(binary()) -> {ok, non_neg_integer(), binary()} | malformed().
decode_varint(<<0:2, N:6, Rest/binary>>) -> {ok, N, Rest};
decode_varint(<<1:2, N:14, Rest/binary>>) when N >= 64 -> {ok, N, Rest};
decode_varint(<<2:2, N:30, Rest/binary>>) when N >= 16384 -> {ok, N, Rest};
decode_varint(_) -> {error, malformed}.

-spec encode_vec(binary()) -> binary().
encode_vec(Bytes) ->
    <<(encode_varint(byte_size(Bytes)))/binary, Bytes/binary>>.

-spec decode_vec(binary()) -> {ok, binary(), binary()} | malformed().
decode_vec(Bin) ->
    maybe
        {ok, Size, Tail} ?= decode_varint(Bin),
        <<Bytes:Size/binary, Rest/binary>> ?= Tail,
        {ok, Bytes, Rest}
    else
        _ -> {error, malformed}
    end.
