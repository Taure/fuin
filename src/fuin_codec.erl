-module(fuin_codec).
-moduledoc """
Variable-size vector length headers, RFC 9420 section 2.1.2.

A length is written in 1, 2 or 4 bytes. The two high bits of the first byte
say which. A length must be written in the fewest bytes that hold it, and a
longer encoding is rejected when read.

`decode_vec/1` returns the bytes of a vector, not its elements. A module that
decodes a vector of structs loops over those bytes itself and must consume
them all.

A decoded binary shares memory with the input it was cut from. Copy it with
`binary:copy/1` before keeping it longer than the input, or the whole input
stays alive with it.
""".

-export([encode_varint/1, decode_varint/1, encode_vec/1, decode_vec/1]).

-export_type([malformed/0]).

-doc "What a decoder here returns for bytes it cannot read.".
-type malformed() :: {error, malformed}.

-doc """
Fails for a length that does not fit in 30 bits.

```erlang
1> fuin_codec:encode_varint(37).
<<37>>
2> fuin_codec:encode_varint(15293).
<<123,189>>
```
""".
-spec encode_varint(0..16#3FFFFFFF) -> binary().
encode_varint(N) when N >= 0 -> varint(N).

varint(N) when N < 64 -> <<0:2, N:6>>;
varint(N) when N < 16384 -> <<1:2, N:14>>;
varint(N) when N < 16#40000000 -> <<2:2, N:30>>.

-doc """
A length and the bytes after it. A length not written in the fewest bytes, or
with the two high bits set, is malformed.

```erlang
1> fuin_codec:decode_varint(<<123, 189, 9>>).
{ok,15293,<<9>>}
2> fuin_codec:decode_varint(<<64, 37>>).
{error,malformed}
```
""".
-spec decode_varint(binary()) -> {ok, 0..16#3FFFFFFF, binary()} | malformed().
decode_varint(<<0:2, N:6, Rest/binary>>) -> {ok, N, Rest};
decode_varint(<<1:2, N:14, Rest/binary>>) when N >= 64 -> {ok, N, Rest};
decode_varint(<<2:2, N:30, Rest/binary>>) when N >= 16384 -> {ok, N, Rest};
decode_varint(_) -> {error, malformed}.

-doc """
Fails for anything but a binary of at most 2^30 - 1 bytes.

```erlang
1> fuin_codec:encode_vec(~"abc").
<<3,97,98,99>>
```
""".
-spec encode_vec(binary()) -> binary().
encode_vec(Bytes) when is_binary(Bytes) ->
    <<(encode_varint(byte_size(Bytes)))/binary, Bytes/binary>>;
encode_vec(_) ->
    %% Not a function_clause: that would put the argument, which may be a
    %% secret, in the stack trace.
    error(badarg).

-doc """
The bytes of a vector and the bytes after it. A length that `decode_varint/1`
refuses, or one longer than the bytes that follow, is malformed.

```erlang
1> fuin_codec:decode_vec(<<3, "abcd">>).
{ok,<<"abc">>,<<"d">>}
2> fuin_codec:decode_vec(<<4, "abc">>).
{error,malformed}
```
""".
-spec decode_vec(binary()) -> {ok, binary(), binary()} | malformed().
decode_vec(Bin) ->
    maybe
        {ok, Size, Tail} ?= decode_varint(Bin),
        <<Bytes:Size/binary, Rest/binary>> ?= Tail,
        {ok, Bytes, Rest}
    else
        _ -> {error, malformed}
    end.
