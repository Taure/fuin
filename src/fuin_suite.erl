-module(fuin_suite).
-moduledoc """
The cipher suites of RFC 9420 section 17.1, and the OTP `crypto` call behind
each primitive a suite names.

A function here that takes a key fails with `badarg` and nothing else. It does
not match its arguments in the function head and it does not let a `crypto`
error through, because both would put the key in the stack trace.
""".

-export([
    find/1,
    nh/1,
    nk/1,
    nn/1,
    hash/2,
    mac/3,
    check_mac/4,
    equal/2,
    seal/5,
    open/5,
    key_pair/1,
    sign/3,
    verify/4,
    encoded/2
]).

-export_type([t/0, kem/0, hash/0, aead/0, sig/0]).

-doc "The KEM of a suite, named by its curve.".
-type kem() :: x25519 | x448 | p256 | p384 | p521.
-doc "The hash of a suite, which its KDF and MAC are built on.".
-type hash() :: fuin_hkdf:hash().
-doc "The AEAD of a suite.".
-type aead() :: aes_128_gcm | aes_256_gcm | chacha20_poly1305.
-doc "The signature scheme of a suite, named by its curve.".
-type sig() :: ed25519 | ed448 | p256 | p384 | p521.
-doc "A cipher suite: its number in section 17.1 and the primitives it names. `find/1` gives one.".
-type t() :: #{id := 1..7, kem := kem(), hash := hash(), aead := aead(), sig := sig()}.

-define(TAG, 16).
-define(P25519, (1 bsl 255 - 19)).

-doc "The suite with that number in RFC 9420 section 17.1. All seven are here.".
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

-doc "The size of a hash output in bytes.".
-spec nh(t()) -> pos_integer().
nh(#{hash := Hash}) -> fuin_hkdf:nh(Hash).

-doc "The size of an AEAD key in bytes.".
-spec nk(t()) -> pos_integer().
nk(#{aead := aes_128_gcm}) -> 16;
nk(#{aead := aes_256_gcm}) -> 32;
nk(#{aead := chacha20_poly1305}) -> 32.

-doc "The size of an AEAD nonce in bytes.".
-spec nn(t()) -> pos_integer().
nn(#{aead := _}) -> 12.

-doc "`Data` hashed with the hash of the suite.".
-spec hash(t(), binary()) -> binary().
hash(#{hash := Hash}, Data) ->
    crypto:hash(Hash, Data).

-doc "HMAC with the hash of the suite.".
-spec mac(t(), binary(), binary()) -> binary().
mac(Suite, Key, Data) ->
    fuin_hkdf:hmac(kdf(Suite), Key, Data).

-doc "Compares in constant time. A tag of the wrong size is not equal.".
-spec check_mac(t(), binary(), binary(), binary()) -> boolean().
check_mac(Suite, Key, Data, Tag) ->
    equal(mac(Suite, Key, Data), Tag).

-doc "Compares two hashes or tags in constant time. Two of different sizes are not equal.".
-spec equal(binary(), binary()) -> boolean().
equal(One, Other) ->
    byte_size(One) =:= byte_size(Other) andalso crypto:hash_equals(One, Other).

-doc "Fails for a key or nonce that is not the size the suite names.".
-spec seal(t(), binary(), binary(), binary(), binary()) -> binary().
seal(Suite, Key, Nonce, Aad, Plaintext) ->
    try
        sized(Suite, Key, Nonce) andalso
            crypto:crypto_one_time_aead(cipher(Suite), Key, Nonce, Plaintext, Aad, ?TAG, true)
    of
        {Ciphertext, Tag} when is_binary(Ciphertext), is_binary(Tag) ->
            <<Ciphertext/binary, Tag/binary>>;
        _ ->
            error(badarg)
    catch
        error:_ -> error(badarg)
    end.

-doc "Fails for a key or nonce that is not the size the suite names.".
-spec open(t(), binary(), binary(), binary(), binary()) -> {ok, binary()} | {error, decrypt}.
open(Suite, Key, Nonce, Aad, Sealed) ->
    try sized(Suite, Key, Nonce) andalso unseal(cipher(Suite), Key, Nonce, Aad, Sealed) of
        false -> error(badarg);
        error -> {error, decrypt};
        Plaintext when is_binary(Plaintext) -> {ok, Plaintext}
    catch
        error:_ -> error(badarg)
    end.

unseal(Cipher, Key, Nonce, Aad, Sealed) when byte_size(Sealed) >= ?TAG ->
    Size = byte_size(Sealed) - ?TAG,
    <<Ciphertext:Size/binary, Tag/binary>> = Sealed,
    crypto:crypto_one_time_aead(Cipher, Key, Nonce, Ciphertext, Aad, Tag, false);
unseal(_, _, _, _, _) ->
    error.

sized(Suite, Key, Nonce) ->
    is_binary(Key) andalso is_binary(Nonce) andalso
        byte_size(Key) =:= nk(Suite) andalso byte_size(Nonce) =:= nn(Suite).

-doc "A fresh signature key pair.".
-spec key_pair(t()) -> {Public :: binary(), Private :: binary()}.
key_pair(Suite) ->
    {Type, _, Curve} = scheme(Suite),
    case crypto:generate_key(generated(Type), Curve) of
        {Public, Private} when is_binary(Public), is_binary(Private) -> {Public, Private}
    end.

generated(eddsa) -> eddsa;
generated(ecdsa) -> ecdh.

-doc """
A signature by `Private`, in the scheme of the suite. Fails with `badarg` for
a key it cannot sign with.
""".
-spec sign(t(), binary(), binary()) -> binary().
sign(Suite, Private, Message) ->
    {Type, Digest, Curve} = scheme(Suite),
    try
        crypto:sign(Type, Digest, Message, [Private, Curve])
    catch
        error:_ -> error(badarg)
    end.

-doc """
Refuses a public key that `encoded/2` refuses.
""".
-spec verify(t(), binary(), binary(), binary()) -> boolean().
verify(Suite, Public, Message, Signature) ->
    {Type, Digest, Curve} = scheme(Suite),
    try
        encoded(Suite, Public) andalso
            crypto:verify(Type, Digest, Message, Signature, [Public, Curve])
    catch
        error:_ -> false
    end.

-doc """
Whether a signature public key is in the one encoding RFC 9420 section 5.1.1
allows, and for Ed25519 not of small order: such a key would verify a
signature that no private key made. An ECDSA key is an uncompressed point.

It is the form that is looked at. A key of the right form that is no point of
the curve passes here, and no signature holds under it.
""".
-spec encoded(t(), binary()) -> boolean().
encoded(#{sig := Sig}, Public) ->
    formed(Sig, Public).

formed(ed25519, <<Y:256/little>>) -> not small_order(Y band (1 bsl 255 - 1));
formed(ed448, <<_:57/binary>>) -> true;
formed(p256, <<4, _:64/binary>>) -> true;
formed(p384, <<4, _:96/binary>>) -> true;
formed(p521, <<4, _:132/binary>>) -> true;
formed(_, _) -> false.

small_order(Y) when Y >= ?P25519 -> true;
small_order(0) -> true;
small_order(1) -> true;
small_order(Y) when Y =:= ?P25519 - 1 -> true;
small_order(16#05FC536D880238B13933C6D305ACDFD5F098EFF289F4C345B027B2C28F95E826) -> true;
small_order(16#7A03AC9277FDC74EC6CC392CFA53202A0F67100D760B3CBA4FD84D3D706A17C7) -> true;
small_order(_) -> false.

kdf(#{hash := Hash}) -> Hash.

cipher(#{aead := Aead}) -> Aead.

scheme(#{sig := ed25519}) -> {eddsa, none, ed25519};
scheme(#{sig := ed448}) -> {eddsa, none, ed448};
scheme(#{sig := p256}) -> {ecdsa, sha256, secp256r1};
scheme(#{sig := p384}) -> {ecdsa, sha384, secp384r1};
scheme(#{sig := p521}) -> {ecdsa, sha512, secp521r1}.
