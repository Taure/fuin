-module(fuin_hpke).
-moduledoc """
HPKE, RFC 9180, in base mode with single-shot encryption.

That is the only part of HPKE that MLS uses. Every key agreement result is
checked before it is used: a public key of the wrong size or form is refused,
and so is an all-zero shared secret (RFC 9180 section 7.1.4).
""".

-export([derive_key_pair/2, public/2, seal/5, open/6]).

-export_type([key_pair/0]).

-type key_pair() :: {Public :: binary(), Private :: binary()}.
-type kem() :: fuin_suite:kem().

-spec derive_key_pair(kem(), binary()) -> key_pair().
derive_key_pair(Kem, Ikm) ->
    Prk = labeled_extract(kem_hash(Kem), kem_suite(Kem), <<>>, ~"dkp_prk", Ikm),
    Private = private(Kem, Prk),
    {public(Kem, Private), Private}.

-spec public(kem(), binary()) -> binary().
public(Kem, Private) ->
    case crypto:generate_key(ecdh, curve(Kem), Private) of
        {Public, _} when is_binary(Public) -> Public
    end.

-spec seal(fuin_suite:t(), binary(), binary(), binary(), binary()) ->
    {ok, Enc :: binary(), Ciphertext :: binary()} | {error, invalid_key}.
seal(#{kem := Kem} = Suite, Recipient, Info, Aad, Plaintext) ->
    {Enc, Ephemeral} = generate(Kem),
    maybe
        {ok, Dh} ?= dh(Kem, Recipient, Ephemeral),
        Shared = shared(Kem, Dh, <<Enc/binary, Recipient/binary>>),
        {Key, Nonce} = schedule(Suite, Shared, Info),
        {ok, Enc, fuin_suite:seal(Suite, Key, Nonce, Aad, Plaintext)}
    end.

-spec open(fuin_suite:t(), binary(), binary(), binary(), binary(), binary()) ->
    {ok, binary()} | {error, invalid_key | decrypt}.
open(#{kem := Kem} = Suite, Enc, Private, Info, Aad, Ciphertext) ->
    maybe
        {ok, Dh} ?= dh(Kem, Enc, Private),
        Shared = shared(Kem, Dh, <<Enc/binary, (public(Kem, Private))/binary>>),
        {Key, Nonce} = schedule(Suite, Shared, Info),
        fuin_suite:open(Suite, Key, Nonce, Aad, Ciphertext)
    end.

generate(Kem) ->
    case crypto:generate_key(ecdh, curve(Kem)) of
        {Public, Private} when is_binary(Public), is_binary(Private) -> {Public, Private}
    end.

dh(Kem, Public, Private) ->
    case well_formed(Kem, Public) of
        true ->
            try crypto:compute_key(ecdh, Public, Private, curve(Kem)) of
                Dh -> nonzero(Dh)
            catch
                error:_ -> {error, invalid_key}
            end;
        false ->
            {error, invalid_key}
    end.

well_formed(Kem, Public) when Kem =:= x25519; Kem =:= x448 ->
    byte_size(Public) =:= npk(Kem);
well_formed(Kem, <<4, _/binary>> = Public) ->
    byte_size(Public) =:= npk(Kem);
well_formed(_, _) ->
    false.

nonzero(Dh) ->
    case binary:copy(<<0>>, byte_size(Dh)) of
        Dh -> {error, invalid_key};
        _ -> {ok, Dh}
    end.

shared(Kem, Dh, Context) ->
    Hash = kem_hash(Kem),
    Suite = kem_suite(Kem),
    Prk = labeled_extract(Hash, Suite, <<>>, ~"eae_prk", Dh),
    labeled_expand(Hash, Suite, Prk, ~"shared_secret", Context, fuin_hkdf:nh(Hash)).

schedule(#{kem := Kem, hash := Hash, aead := Aead} = Suite, Shared, Info) ->
    Id = <<"HPKE", (kem_id(Kem)):16, (kdf_id(Hash)):16, (aead_id(Aead)):16>>,
    PskIdHash = labeled_extract(Hash, Id, <<>>, ~"psk_id_hash", <<>>),
    InfoHash = labeled_extract(Hash, Id, <<>>, ~"info_hash", Info),
    Context = <<0, PskIdHash/binary, InfoHash/binary>>,
    Secret = labeled_extract(Hash, Id, Shared, ~"secret", <<>>),
    Key = labeled_expand(Hash, Id, Secret, ~"key", Context, fuin_suite:nk(Suite)),
    Nonce = labeled_expand(Hash, Id, Secret, ~"base_nonce", Context, fuin_suite:nn(Suite)),
    {Key, Nonce}.

private(Kem, Prk) when Kem =:= x25519; Kem =:= x448 ->
    labeled_expand(kem_hash(Kem), kem_suite(Kem), Prk, ~"sk", <<>>, nsk(Kem));
private(Kem, Prk) ->
    {_, _, _, Order, _} = crypto:ec_curve(curve(Kem)),
    candidate(Kem, Prk, binary:decode_unsigned(Order), 0).

candidate(Kem, Prk, Order, Counter) when Counter < 256 ->
    <<First, Rest/binary>> =
        labeled_expand(kem_hash(Kem), kem_suite(Kem), Prk, ~"candidate", <<Counter>>, nsk(Kem)),
    Private = <<(First band mask(Kem)), Rest/binary>>,
    case binary:decode_unsigned(Private) of
        Scalar when Scalar > 0, Scalar < Order -> Private;
        _ -> candidate(Kem, Prk, Order, Counter + 1)
    end.

labeled_extract(Hash, Suite, Salt, Label, Ikm) ->
    fuin_hkdf:extract(Hash, Salt, <<"HPKE-v1", Suite/binary, Label/binary, Ikm/binary>>).

labeled_expand(Hash, Suite, Prk, Label, Info, Length) ->
    Labeled = <<Length:16, "HPKE-v1", Suite/binary, Label/binary, Info/binary>>,
    fuin_hkdf:expand(Hash, Prk, Labeled, Length).

kem_suite(Kem) -> <<"KEM", (kem_id(Kem)):16>>.

kem_id(p256) -> 16#0010;
kem_id(p384) -> 16#0011;
kem_id(p521) -> 16#0012;
kem_id(x25519) -> 16#0020;
kem_id(x448) -> 16#0021.

kem_hash(p256) -> sha256;
kem_hash(p384) -> sha384;
kem_hash(p521) -> sha512;
kem_hash(x25519) -> sha256;
kem_hash(x448) -> sha512.

kdf_id(sha256) -> 1;
kdf_id(sha384) -> 2;
kdf_id(sha512) -> 3.

aead_id(aes_128_gcm) -> 1;
aead_id(aes_256_gcm) -> 2;
aead_id(chacha20_poly1305) -> 3.

curve(p256) -> secp256r1;
curve(p384) -> secp384r1;
curve(p521) -> secp521r1;
curve(x25519) -> x25519;
curve(x448) -> x448.

nsk(p256) -> 32;
nsk(p384) -> 48;
nsk(p521) -> 66;
nsk(x25519) -> 32;
nsk(x448) -> 56.

npk(p256) -> 65;
npk(p384) -> 97;
npk(p521) -> 133;
npk(x25519) -> 32;
npk(x448) -> 56.

mask(p521) -> 16#01;
mask(_) -> 16#ff.
