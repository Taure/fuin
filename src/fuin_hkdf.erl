-module(fuin_hkdf).
-moduledoc """
HKDF, RFC 5869, over the HMAC in OTP `crypto`.

Both functions take secrets. They fail with `badarg` and nothing else, so a
key never reaches a stack trace.
""".

-export([hmac/3, extract/3, expand/4, nh/1]).

-export_type([hash/0]).

-doc "A hash function for HMAC and HKDF.".
-type hash() :: sha256 | sha384 | sha512.

-doc "The size of a hash output in bytes.".
-spec nh(hash()) -> pos_integer().
nh(sha256) -> 32;
nh(sha384) -> 48;
nh(sha512) -> 64.

-doc "HKDF-Extract, RFC 5869 section 2.2.".
-spec extract(hash(), binary(), binary()) -> binary().
extract(Hash, Salt, Ikm) ->
    hmac(Hash, Salt, Ikm).

-doc "Fails for a length over 255 hash outputs.".
-spec expand(hash(), binary(), binary(), non_neg_integer()) -> binary().
expand(Hash, Prk, Info, Length) ->
    case is_binary(Info) andalso is_integer(Length) andalso Length =< 255 * nh(Hash) of
        true -> expand(Hash, Prk, Info, Length, 1, <<>>, <<>>);
        false -> error(badarg)
    end.

expand(Hash, Prk, Info, Length, Block, Last, Okm) ->
    case byte_size(Okm) >= Length of
        true ->
            binary:part(Okm, 0, Length);
        false ->
            Next = hmac(Hash, Prk, <<Last/binary, Info/binary, Block>>),
            expand(Hash, Prk, Info, Length, Block + 1, Next, <<Okm/binary, Next/binary>>)
    end.

-doc "HMAC. Fails with `badarg` for anything `crypto` refuses.".
-spec hmac(hash(), binary(), binary()) -> binary().
hmac(Hash, Key, Data) ->
    try
        crypto:mac(hmac, Hash, Key, Data)
    catch
        error:_ -> error(badarg)
    end.
