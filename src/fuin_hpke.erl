-module(fuin_hpke).
-moduledoc """
HPKE, RFC 9180, in base mode: single-shot encryption, and a secret exported
without encrypting anything.

Those are the only parts of HPKE that MLS uses. Every key agreement result is
checked before it is used: a public key of the wrong size or form is refused,
and so is an all-zero shared secret (RFC 9180 section 7.1.4).
""".

-export([
    derive_key_pair/2,
    public/2,
    valid/2,
    context/2,
    seal/5,
    seal_to/5,
    open/6,
    export_to/5,
    export_from/6
]).

-export_type([key_pair/0, context/0]).

-define(P25519, ((1 bsl 255) - 19)).
-define(P448, ((1 bsl 448) - (1 bsl 224) - 1)).
-define(ORDER_8, 325606250916557431795983626356110631294008115727848805560023387167927233504).
-define(ORDER_8_TOO,
    39382357235489614581723060781553021112529911719440698176882885853963445705823
).

-doc "A public key and its private key. The private key is a secret, see ADR 0002.".
-type key_pair() :: {Public :: binary(), Private :: binary()}.

-doc """
The part of the key schedule that the info alone decides, for one suite:
`context/2` makes it, `seal_to/5` takes it. It holds nothing secret.
""".
-opaque context() :: {context, 1..7, binary()}.

-doc """
DeriveKeyPair of RFC 9180 section 7.1.3 for the KEM of the suite. The same
input gives the same pair.
""".
-spec derive_key_pair(fuin_suite:t(), binary()) -> key_pair().
derive_key_pair(Suite, Ikm) ->
    Kem = kem(Suite),
    Prk = labeled_extract(kem_hash(Kem), kem_suite(Kem), <<>>, ~"dkp_prk", Ikm),
    Private = private(Kem, Prk),
    {public_key(Kem, Private), Private}.

-doc "Fails for a private key that is the wrong size or out of range.".
-spec public(fuin_suite:t(), binary()) -> binary().
public(Suite, Private) ->
    public_key(kem(Suite), Private).

-doc """
Whether a public key can be encrypted to: the size and encoding the suite
names and a point that gives a shared secret. `seal/5` does not fail for a key
that passes. It costs no scalar multiplication, so a whole tree of keys can be
checked.

For X25519 and X448 only the smallest encoding of a point passes. RFC 7748
reads a coordinate modulo the prime, so a point has more than one, and a key
could otherwise be in a group twice.
""".
-spec valid(fuin_suite:t(), term()) -> boolean().
valid(Suite, Public) ->
    is_binary(Public) andalso sound(kem(Suite), Public).

%% The points left out for X25519 and X448 are the ones of small order, on the
%% curve and on its twist: every private key takes them to zero.
sound(x25519, <<U:256/little>>) ->
    U > 1 andalso U < ?P25519 - 1 andalso U =/= ?ORDER_8 andalso U =/= ?ORDER_8_TOO;
sound(x448, <<U:448/little>>) ->
    U > 1 andalso U < ?P448 - 1;
sound(Kem, <<4, Point/binary>>) when Kem =:= p256; Kem =:= p384; Kem =:= p521 ->
    Size = (npk(Kem) - 1) div 2,
    case Point of
        <<X:Size/unit:8, Y:Size/unit:8>> -> on_curve(Kem, X, Y);
        _ -> false
    end;
sound(_, _) ->
    false.

%% SP 800-56A partial validation, which RFC 9180 section 7.1.4 asks for. These
%% curves have cofactor one, so a point on the curve is a point of full order.
on_curve(Kem, X, Y) ->
    {Prime, B} = weierstrass(Kem),
    X < Prime andalso Y < Prime andalso (Y * Y - (X * X * X - 3 * X + B)) rem Prime =:= 0.

%% The prime and the constant term of y^2 = x^3 - 3x + b, FIPS 186-4 D.1.2.
weierstrass(p256) ->
    {
        (1 bsl 256) - (1 bsl 224) + (1 bsl 192) + (1 bsl 96) - 1,
        16#5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
    };
weierstrass(p384) ->
    {
        (1 bsl 384) - (1 bsl 128) - (1 bsl 96) + (1 bsl 32) - 1,
        16#B3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF
    };
weierstrass(p521) ->
    {
        (1 bsl 521) - 1,
        16#51953EB9618E1C9A1F929A21A0B68540EEA2DA725B99B315F3B8B489918EF109E156193951EC7E937B1652C0BD3BB1BF073573DF883D2C34F1EF451FD46B503F00
    }.

public_key(Kem, Private) ->
    try usable(Kem, Private) andalso crypto:generate_key(ecdh, curve(Kem), Private) of
        {Public, _} when is_binary(Public) -> Public;
        _ -> error(invalid_private_key)
    catch
        error:_ -> error(invalid_private_key)
    end.

usable(Kem, Private) when Kem =:= x25519; Kem =:= x448 ->
    is_binary(Private) andalso byte_size(Private) =:= nsk(Kem);
usable(Kem, Private) ->
    is_binary(Private) andalso byte_size(Private) =:= nsk(Kem) andalso
        in_range(binary:decode_unsigned(Private), order(Kem)).

in_range(Scalar, Order) ->
    Scalar > 0 andalso Scalar < Order.

order(Kem) ->
    {_, _, _, Order, _} = crypto:ec_curve(curve(Kem)),
    binary:decode_unsigned(Order).

-doc """
Single-shot encryption to a public key in base mode, RFC 9180 section 6.1.
`invalid_key` is a recipient key that cannot be encrypted to.
""".
-spec seal(fuin_suite:t(), binary(), binary(), binary(), binary()) ->
    {ok, Enc :: binary(), Ciphertext :: binary()} | {error, invalid_key}.
seal(Suite, Recipient, Info, Aad, Plaintext) ->
    seal_to(Suite, Recipient, context(Suite, Info), Aad, Plaintext).

-doc """
The key schedule context of RFC 9180 section 5.1 for an info, in base mode.
The info is hashed into it, so for one info and many recipients it is made
once and given to `seal_to/5`.
""".
-spec context(fuin_suite:t(), Info :: binary()) -> context().
context(#{id := SuiteId} = Suite, Info) ->
    {context, SuiteId, hashed(Suite, Info)}.

-doc """
`seal/5` with the context of its info made before. Fails with `badarg` for
what is not a context, and for one made for another suite, before anything
is encrypted.
""".
-spec seal_to(fuin_suite:t(), binary(), context(), binary(), binary()) ->
    {ok, Enc :: binary(), Ciphertext :: binary()} | {error, invalid_key}.
seal_to(Suite, Recipient, Context, Aad, Plaintext) ->
    Bytes =
        case {Suite, Context} of
            {#{id := SuiteId}, {context, SuiteId, Hashed}} when is_binary(Hashed) -> Hashed;
            _ -> error(badarg)
        end,
    Kem = kem(Suite),
    {Enc, Ephemeral} = generate(Kem),
    maybe
        {ok, Dh} ?= dh(Kem, Recipient, Ephemeral),
        Shared = shared(Kem, Dh, <<Enc/binary, Recipient/binary>>),
        {Key, Nonce} = schedule(Suite, Shared, Bytes),
        {ok, Enc, fuin_suite:seal(Suite, Key, Nonce, Aad, Plaintext)}
    end.

-doc "Fails for a private key that is the wrong size or out of range.".
-spec open(fuin_suite:t(), binary(), binary(), binary(), binary(), binary()) ->
    {ok, binary()} | {error, invalid_key | decrypt}.
open(Suite, Enc, Private, Info, Aad, Ciphertext) ->
    Kem = kem(Suite),
    Public = public_key(Kem, Private),
    maybe
        {ok, Dh} ?= dh(Kem, Enc, Private),
        Shared = shared(Kem, Dh, <<Enc/binary, Public/binary>>),
        {Key, Nonce} = schedule(Suite, Shared, hashed(Suite, Info)),
        fuin_suite:open(Suite, Key, Nonce, Aad, Ciphertext)
    end.

-doc """
A secret shared with the owner of a public key, RFC 9180 sections 5.1.1 and
5.3, and what the owner needs to come to the same secret.
""".
-spec export_to(fuin_suite:t(), binary(), binary(), binary(), pos_integer()) ->
    {ok, Enc :: binary(), Secret :: binary()} | {error, invalid_key}.
export_to(Suite, Recipient, Info, Context, Length) ->
    Kem = kem(Suite),
    {Enc, Ephemeral} = generate(Kem),
    maybe
        {ok, Dh} ?= dh(Kem, Recipient, Ephemeral),
        Shared = shared(Kem, Dh, <<Enc/binary, Recipient/binary>>),
        {ok, Enc, exported(Suite, Shared, Info, Context, Length)}
    else
        {error, invalid_key} -> {error, invalid_key}
    end.

-doc "Fails for a private key that is the wrong size or out of range.".
-spec export_from(fuin_suite:t(), binary(), binary(), binary(), binary(), pos_integer()) ->
    {ok, Secret :: binary()} | {error, invalid_key}.
export_from(Suite, Enc, Private, Info, Context, Length) ->
    Kem = kem(Suite),
    Public = public_key(Kem, Private),
    maybe
        {ok, Dh} ?= dh(Kem, Enc, Private),
        Shared = shared(Kem, Dh, <<Enc/binary, Public/binary>>),
        {ok, exported(Suite, Shared, Info, Context, Length)}
    else
        {error, invalid_key} -> {error, invalid_key}
    end.

kem(#{kem := Kem}) -> Kem.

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
    case crypto:hash_equals(Dh, binary:copy(<<0>>, byte_size(Dh))) of
        true -> {error, invalid_key};
        false -> {ok, Dh}
    end.

shared(Kem, Dh, Context) ->
    Hash = kem_hash(Kem),
    Suite = kem_suite(Kem),
    Prk = labeled_extract(Hash, Suite, <<>>, ~"eae_prk", Dh),
    labeled_expand(Hash, Suite, Prk, ~"shared_secret", Context, fuin_hkdf:nh(Hash)).

schedule(Suite, Shared, Context) ->
    {Hash, Id, Secret} = scheduled(Suite, Shared),
    Key = labeled_expand(Hash, Id, Secret, ~"key", Context, fuin_suite:nk(Suite)),
    Nonce = labeled_expand(Hash, Id, Secret, ~"base_nonce", Context, fuin_suite:nn(Suite)),
    {Key, Nonce}.

exported(Suite, Shared, Info, Exported, Length) ->
    {Hash, Id, Secret} = scheduled(Suite, Shared),
    Context = hashed(Suite, Info),
    Exporter = labeled_expand(Hash, Id, Secret, ~"exp", Context, fuin_hkdf:nh(Hash)),
    labeled_expand(Hash, Id, Exporter, ~"sec", Exported, Length).

scheduled(Suite, Shared) ->
    #{hash := Hash} = Suite,
    Id = suite_id(Suite),
    {Hash, Id, labeled_extract(Hash, Id, Shared, ~"secret", <<>>)}.

%% The key schedule context of base mode, section 5.1.
hashed(Suite, Info) ->
    #{hash := Hash} = Suite,
    Id = suite_id(Suite),
    PskIdHash = labeled_extract(Hash, Id, <<>>, ~"psk_id_hash", <<>>),
    InfoHash = labeled_extract(Hash, Id, <<>>, ~"info_hash", Info),
    <<0, PskIdHash/binary, InfoHash/binary>>.

suite_id(#{kem := Kem, hash := Hash, aead := Aead}) ->
    <<"HPKE", (kem_id(Kem)):16, (kdf_id(Hash)):16, (aead_id(Aead)):16>>.

private(Kem, Prk) when Kem =:= x25519; Kem =:= x448 ->
    labeled_expand(kem_hash(Kem), kem_suite(Kem), Prk, ~"sk", <<>>, nsk(Kem));
private(Kem, Prk) ->
    candidate(Kem, Prk, order(Kem), 0).

candidate(Kem, Prk, Order, Counter) when Counter < 256 ->
    <<First, Rest/binary>> =
        labeled_expand(kem_hash(Kem), kem_suite(Kem), Prk, ~"candidate", <<Counter>>, nsk(Kem)),
    Private = <<(First band mask(Kem)), Rest/binary>>,
    case in_range(binary:decode_unsigned(Private), Order) of
        true -> Private;
        false -> candidate(Kem, Prk, Order, Counter + 1)
    end;
candidate(_, _, _, _) ->
    error(derive_key_pair).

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
