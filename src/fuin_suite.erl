-module(fuin_suite).
-moduledoc """
The cipher suites of RFC 9420 section 17.1, and the OTP `crypto` call behind
each primitive a suite names.
""".

-export([find/1, nh/1, nk/1, nn/1, hash/2, mac/3, seal/5, open/5, sign/3, verify/4]).

-export_type([t/0, kem/0, hash/0, aead/0, sig/0]).

-type kem() :: x25519 | x448 | p256 | p384 | p521.
-type hash() :: sha256 | sha384 | sha512.
-type aead() :: aes_128_gcm | aes_256_gcm | chacha20_poly1305.
-type sig() :: ed25519 | ed448 | p256 | p384 | p521.
-type t() :: #{id := 1..7, kem := kem(), hash := hash(), aead := aead(), sig := sig()}.

-define(TAG, 16).

-spec find(integer()) -> {ok, t()} | {error, unsupported}.
find(1) -> {ok, suite(1, x25519, sha256, aes_128_gcm, ed25519)};
find(2) -> {ok, suite(2, p256, sha256, aes_128_gcm, p256)};
find(3) -> {ok, suite(3, x25519, sha256, chacha20_poly1305, ed25519)};
find(4) -> {ok, suite(4, x448, sha512, aes_256_gcm, ed448)};
find(5) -> {ok, suite(5, p521, sha512, aes_256_gcm, p521)};
find(6) -> {ok, suite(6, x448, sha512, chacha20_poly1305, ed448)};
find(7) -> {ok, suite(7, p384, sha384, aes_256_gcm, p384)};
find(_) -> {error, unsupported}.

suite(Id, Kem, Hash, Aead, Sig) ->
    #{id => Id, kem => Kem, hash => Hash, aead => Aead, sig => Sig}.

-spec nh(t()) -> pos_integer().
nh(#{hash := Hash}) -> fuin_hkdf:nh(Hash).

-spec nk(t()) -> pos_integer().
nk(#{aead := aes_128_gcm}) -> 16;
nk(#{aead := aes_256_gcm}) -> 32;
nk(#{aead := chacha20_poly1305}) -> 32.

-spec nn(t()) -> pos_integer().
nn(#{aead := _}) -> 12.

-spec hash(t(), binary()) -> binary().
hash(#{hash := Hash}, Data) ->
    crypto:hash(Hash, Data).

-spec mac(t(), binary(), binary()) -> binary().
mac(#{hash := Hash}, Key, Data) ->
    crypto:mac(hmac, Hash, Key, Data).

-spec seal(t(), binary(), binary(), binary(), binary()) -> binary().
seal(#{aead := Aead}, Key, Nonce, Aad, Plaintext) ->
    {Ciphertext, Tag} = crypto:crypto_one_time_aead(Aead, Key, Nonce, Plaintext, Aad, ?TAG, true),
    <<Ciphertext/binary, Tag/binary>>.

-spec open(t(), binary(), binary(), binary(), binary()) -> {ok, binary()} | {error, decrypt}.
open(#{aead := Aead}, Key, Nonce, Aad, Sealed) when byte_size(Sealed) >= ?TAG ->
    Size = byte_size(Sealed) - ?TAG,
    <<Ciphertext:Size/binary, Tag/binary>> = Sealed,
    case crypto:crypto_one_time_aead(Aead, Key, Nonce, Ciphertext, Aad, Tag, false) of
        error -> {error, decrypt};
        Plaintext when is_binary(Plaintext) -> {ok, Plaintext}
    end;
open(_, _, _, _, _) ->
    {error, decrypt}.

-spec sign(t(), binary(), binary()) -> binary().
sign(#{sig := Sig}, Private, Message) ->
    {Type, Digest, Curve} = scheme(Sig),
    crypto:sign(Type, Digest, Message, [Private, Curve]).

-spec verify(t(), binary(), binary(), binary()) -> boolean().
verify(#{sig := Sig}, Public, Message, Signature) ->
    {Type, Digest, Curve} = scheme(Sig),
    try
        crypto:verify(Type, Digest, Message, Signature, [Public, Curve])
    catch
        error:_ -> false
    end.

scheme(ed25519) -> {eddsa, none, ed25519};
scheme(ed448) -> {eddsa, none, ed448};
scheme(p256) -> {ecdsa, sha256, secp256r1};
scheme(p384) -> {ecdsa, sha384, secp384r1};
scheme(p521) -> {ecdsa, sha512, secp521r1}.
