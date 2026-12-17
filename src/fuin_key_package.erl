-module(fuin_key_package).
-moduledoc """
Key packages, RFC 9420 section 10: what a client publishes so that others can
add it to a group while it is away.

A key package is for one use. The private keys that go with it are a secret,
see ADR 0002, and a function here that takes them fails with `badarg` and
nothing else.
""".

-export([new/4, check/3, ref/2]).

-export_type([private/0]).

-doc "The private keys of a key package: its init key, its leaf key and its signature key.".
-type private() :: #{init := binary(), encryption := binary(), signature := binary()}.

-doc """
A key package with a basic credential, for the lifetime given in seconds since
1970, and the private keys that go with it. `SignaturePair` is the long-term
key pair of the client, as `fuin_suite:key_pair/1` makes one.
""".
-spec new(
    fuin_suite:t(),
    {Public :: binary(), Private :: binary()},
    Identity :: binary(),
    {NotBefore :: fuin_wire:u64(), NotAfter :: fuin_wire:u64()}
) -> {fuin_wire:key_package(), private()}.
new(Suite, SignaturePair, Identity, Lifetime) ->
    try
        #{id := Id} = Suite,
        {SignaturePublic, SignaturePrivate} = SignaturePair,
        {NotBefore, NotAfter} = Lifetime,
        true = is_binary(Identity),
        Size = fuin_suite:nh(Suite),
        {InitPublic, InitPrivate} = fuin_hpke:derive_key_pair(
            Suite, crypto:strong_rand_bytes(Size)
        ),
        {Public, Private} = fuin_hpke:derive_key_pair(Suite, crypto:strong_rand_bytes(Size)),
        Leaf = fuin_leaf_node:sign(
            Suite,
            SignaturePrivate,
            #{
                encryption_key => Public,
                signature_key => SignaturePublic,
                credential => {basic, Identity},
                capabilities => #{
                    versions => [1],
                    cipher_suites => [Id],
                    extensions => [],
                    proposals => [],
                    credentials => [1]
                },
                source => {key_package, NotBefore, NotAfter},
                extensions => [],
                signature => <<>>
            },
            none
        ),
        Unsigned = #{
            version => 1,
            cipher_suite => Id,
            init_key => InitPublic,
            leaf_node => Leaf,
            extensions => [],
            signature => <<>>
        },
        Signature = fuin_crypto:sign_with_label(
            Suite, SignaturePrivate, ~"KeyPackageTBS", fuin_encode:key_package_tbs(Unsigned)
        ),
        {Unsigned#{signature := Signature}, #{
            init => InitPrivate, encryption => Private, signature => SignaturePrivate
        }}
    catch
        error:_ -> error(badarg)
    end.

-doc """
Section 10.1: the version and the suite are the group's, the leaf is one a key
package may carry and suits the group, both signatures hold, and the init key
is a key that can be encrypted to and is not the leaf key.
""".
-spec check(fuin_suite:t(), fuin_wire:key_package(), fuin_leaf_node:rules()) ->
    ok
    | {error,
        version
        | cipher_suite
        | credential
        | capabilities
        | extensions
        | source
        | lifetime
        | invalid_key
        | signature}.
check(#{id := Id} = Suite, KeyPackage, Rules) ->
    #{
        version := Version,
        cipher_suite := Named,
        init_key := InitKey,
        leaf_node := #{encryption_key := LeafKey, signature_key := SignatureKey} = Leaf,
        signature := Signature
    } = KeyPackage,
    maybe
        ok ?= holds(Version =:= 1, version),
        ok ?= holds(Named =:= Id, cipher_suite),
        ok ?= fuin_leaf_node:suits(Suite, Leaf, key_package, Rules),
        ok ?= holds(InitKey =/= LeafKey andalso fuin_hpke:valid(Suite, InitKey), invalid_key),
        ok ?= holds(fuin_leaf_node:verify(Suite, Leaf, none), signature),
        holds(
            fuin_crypto:verify_with_label(
                Suite,
                SignatureKey,
                ~"KeyPackageTBS",
                fuin_encode:key_package_tbs(KeyPackage),
                Signature
            ),
            signature
        )
    end.

holds(true, _) -> ok;
holds(false, Reason) -> {error, Reason}.

-doc "The reference a Welcome names a key package by, section 5.2.".
-spec ref(fuin_suite:t(), fuin_wire:key_package()) -> binary().
ref(Suite, KeyPackage) ->
    fuin_crypto:key_package_ref(Suite, fuin_encode:key_package(KeyPackage)).
