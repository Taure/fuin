-module(fuin_hkdf).
-moduledoc """
HKDF, RFC 5869, over the HMAC in OTP `crypto`.
""".

-export([extract/3, expand/4, nh/1]).

-type hash() :: sha256 | sha384 | sha512.

-spec nh(hash()) -> pos_integer().
nh(sha256) -> 32;
nh(sha384) -> 48;
nh(sha512) -> 64.

-spec extract(hash(), binary(), binary()) -> binary().
extract(Hash, <<>>, Ikm) ->
    extract(Hash, binary:copy(<<0>>, nh(Hash)), Ikm);
extract(Hash, Salt, Ikm) ->
    crypto:mac(hmac, Hash, Salt, Ikm).

-spec expand(hash(), binary(), binary(), non_neg_integer()) -> binary().
expand(Hash, Prk, Info, Length) ->
    true = Length =< 255 * nh(Hash),
    expand(Hash, Prk, Info, Length, 1, <<>>, <<>>).

expand(_, _, _, Length, _, _, Okm) when byte_size(Okm) >= Length ->
    binary:part(Okm, 0, Length);
expand(Hash, Prk, Info, Length, Block, Last, Okm) ->
    Next = crypto:mac(hmac, Hash, Prk, <<Last/binary, Info/binary, Block>>),
    expand(Hash, Prk, Info, Length, Block + 1, Next, <<Okm/binary, Next/binary>>).
