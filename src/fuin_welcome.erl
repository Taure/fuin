-module(fuin_welcome).
-moduledoc """
Welcome messages, RFC 9420 section 12.4.3.1: how a new member is handed the
secrets of the group it was added to.

The group's state is in a GroupInfo, encrypted under a key that comes from the
joiner secret. The joiner secret is in a GroupSecrets, encrypted to the init
key of each new member's key package.

Everything here handles secrets, see ADR 0002. A function that fails, fails
with `badarg` and nothing else.
""".

-export([sign/3, verify/3, seal/6, open/4, info/4]).

-doc "Sets the signature of a GroupInfo. The one it came with is ignored.".
-spec sign(fuin_suite:t(), binary(), fuin_wire:group_info()) -> fuin_wire:group_info().
sign(Suite, SignatureKey, GroupInfo) ->
    try
        GroupInfo#{
            signature := fuin_crypto:sign_with_label(
                Suite, SignatureKey, ~"GroupInfoTBS", fuin_encode:group_info_tbs(GroupInfo)
            )
        }
    catch
        error:_ -> error(badarg)
    end.

-doc "Whether the member with this signature key signed the GroupInfo.".
-spec verify(fuin_suite:t(), binary(), fuin_wire:group_info()) -> boolean().
verify(Suite, PublicKey, #{signature := Signature} = GroupInfo) ->
    fuin_crypto:verify_with_label(
        Suite, PublicKey, ~"GroupInfoTBS", fuin_encode:group_info_tbs(GroupInfo), Signature
    ).

-doc """
A Welcome for the new members of one commit. Each comes as its key package
and the path secret it is to learn, or `undefined` if the commit had no path.
`Psks` are the ones the commit used, in its order, and `PskSecret` what they
came to.
""".
-spec seal(
    fuin_suite:t(),
    fuin_wire:group_info(),
    Joiner :: binary(),
    PskSecret :: binary(),
    [fuin_wire:psk_id()],
    [{fuin_wire:key_package(), PathSecret :: binary() | undefined}]
) -> fuin_wire:welcome().
seal(Suite, GroupInfo, Joiner, PskSecret, Psks, Members) ->
    try
        #{id := Id} = Suite,
        {Key, Nonce} = keys(Suite, Joiner, PskSecret),
        Encrypted = fuin_suite:seal(Suite, Key, Nonce, <<>>, fuin_encode:group_info(GroupInfo)),
        %% The encrypted GroupInfo is the context of every one of these, and
        %% it holds the tree: hashed here once, not once for each member.
        Context = fuin_crypto:encryption_context(Suite, ~"Welcome", Encrypted),
        #{
            cipher_suite => Id,
            secrets => [
                sealed(Suite, Context, KeyPackage, #{
                    joiner_secret => Joiner, path_secret => PathSecret, psks => Psks
                })
             || {KeyPackage, PathSecret} <- Members
            ],
            encrypted_group_info => Encrypted
        }
    catch
        error:_ -> error(badarg)
    end.

sealed(Suite, Context, #{init_key := InitKey} = KeyPackage, Secrets) ->
    {ok, KemOutput, Ciphertext} = fuin_crypto:encrypt_to(
        Suite, InitKey, Context, fuin_encode:group_secrets(Secrets)
    ),
    #{
        new_member => fuin_key_package:ref(Suite, KeyPackage),
        encrypted_group_secrets => {KemOutput, Ciphertext}
    }.

keys(Suite, Joiner, PskSecret) ->
    Secret = fuin_key_schedule:welcome(Suite, Joiner, PskSecret),
    {
        fuin_crypto:expand_with_label(Suite, Secret, ~"key", <<>>, fuin_suite:nk(Suite)),
        fuin_crypto:expand_with_label(Suite, Secret, ~"nonce", <<>>, fuin_suite:nn(Suite))
    }.

-doc """
The group secrets a Welcome holds for the owner of a key package: the joiner
secret, the path secret if there is one, and the PSKs the new member must have
to go on. The result is a secret.
""".
-spec open(fuin_suite:t(), fuin_wire:welcome(), fuin_wire:key_package(), InitPrivate :: binary()) ->
    {ok, fuin_wire:group_secrets()} | {error, cipher_suite | not_for_me | decrypt | malformed}.
open(Suite, Welcome, KeyPackage, InitPrivate) ->
    try
        #{id := Id} = Suite,
        true = is_binary(InitPrivate),
        #{cipher_suite := Named, secrets := Secrets, encrypted_group_info := Encrypted} = Welcome,
        Ref = fuin_key_package:ref(Suite, KeyPackage),
        Mine = [
            Ciphertext
         || #{new_member := Member, encrypted_group_secrets := Ciphertext} <- Secrets,
            Member =:= Ref
        ],
        case {Named, Mine} of
            {Id, [{KemOutput, Ciphertext} | _]} ->
                case
                    fuin_crypto:decrypt_with_label(
                        Suite, InitPrivate, ~"Welcome", Encrypted, KemOutput, Ciphertext
                    )
                of
                    {ok, Plaintext} -> fuin_decode:group_secrets(Plaintext);
                    {error, _} -> {error, decrypt}
                end;
            {Id, []} ->
                {error, not_for_me};
            {_, _} ->
                {error, cipher_suite}
        end
    catch
        error:_ -> error(badarg)
    end.

-doc """
The GroupInfo of a Welcome, once the joiner secret is known and the PSKs the
group secrets name have been looked up and chained into `PskSecret`. Nothing
in it is checked: not its signature, not its confirmation tag.
""".
-spec info(fuin_suite:t(), fuin_wire:welcome(), Joiner :: binary(), PskSecret :: binary()) ->
    {ok, fuin_wire:group_info()} | {error, decrypt | malformed}.
info(Suite, Welcome, Joiner, PskSecret) ->
    try
        #{encrypted_group_info := Encrypted} = Welcome,
        {Key, Nonce} = keys(Suite, Joiner, PskSecret),
        case fuin_suite:open(Suite, Key, Nonce, <<>>, Encrypted) of
            {ok, Plaintext} -> fuin_decode:group_info(Plaintext);
            {error, decrypt} -> {error, decrypt}
        end
    catch
        error:_ -> error(badarg)
    end.
