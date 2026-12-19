-module(fuin_crypto).
-moduledoc """
The labelled constructions of RFC 9420: sections 5.1.2, 5.1.3, 5.2 and 8.

Every signature, public key encryption, hash reference and key derivation in
MLS mixes in a label, so a value made for one purpose cannot be replayed for
another.
""".

-export([
    expand_with_label/5,
    derive_secret/3,
    derive_tree_secret/5,
    ref_hash/3,
    key_package_ref/2,
    proposal_ref/2,
    sign_with_label/4,
    verify_with_label/5,
    encrypt_with_label/5,
    encryption_context/3,
    encrypt_to/4,
    decrypt_with_label/6
]).

-doc "ExpandWithLabel, section 8.".
-spec expand_with_label(fuin_suite:t(), binary(), binary(), binary(), non_neg_integer()) ->
    binary().
expand_with_label(Suite, Secret, Label, Context, Length) ->
    #{hash := Hash} = Suite,
    fuin_hkdf:expand(Hash, Secret, <<Length:16, (labeled(Label, Context))/binary>>, Length).

-doc "DeriveSecret, section 8: `expand_with_label/5` with no context, to the size of a hash.".
-spec derive_secret(fuin_suite:t(), binary(), binary()) -> binary().
derive_secret(Suite, Secret, Label) ->
    expand_with_label(Suite, Secret, Label, <<>>, fuin_suite:nh(Suite)).

-doc "Fails for a generation that does not fit in 32 bits, where it would wrap.".
-spec derive_tree_secret(
    fuin_suite:t(), binary(), binary(), 0..16#FFFFFFFF, non_neg_integer()
) -> binary().
derive_tree_secret(Suite, Secret, Label, Generation, Length) ->
    true = is_integer(Generation) andalso Generation >= 0 andalso Generation =< 16#FFFFFFFF,
    expand_with_label(Suite, Secret, Label, <<Generation:32>>, Length).

-doc "The reference of an encoded key package, section 5.2.".
-spec key_package_ref(fuin_suite:t(), binary()) -> binary().
key_package_ref(Suite, KeyPackage) ->
    ref_hash(Suite, ~"MLS 1.0 KeyPackage Reference", KeyPackage).

-doc """
The reference of a proposal, section 5.2, over the encoded
AuthenticatedContent that carried it.
""".
-spec proposal_ref(fuin_suite:t(), binary()) -> binary().
proposal_ref(Suite, AuthenticatedContent) ->
    ref_hash(Suite, ~"MLS 1.0 Proposal Reference", AuthenticatedContent).

-doc """
Takes the whole label. Unlike the other functions here it does not add the
`MLS 1.0 ` prefix. Use `key_package_ref/2` or `proposal_ref/2`.
""".
-spec ref_hash(fuin_suite:t(), binary(), binary()) -> binary().
ref_hash(Suite, Label, Value) ->
    fuin_suite:hash(Suite, <<
        (fuin_codec:encode_vec(Label))/binary, (fuin_codec:encode_vec(Value))/binary
    >>).

-doc "SignWithLabel, section 5.1.2. Fails with `badarg` for a key the suite cannot sign with.".
-spec sign_with_label(fuin_suite:t(), binary(), binary(), binary()) -> binary().
sign_with_label(Suite, Private, Label, Content) ->
    fuin_suite:sign(Suite, Private, labeled(Label, Content)).

-doc """
VerifyWithLabel, section 5.1.2. A public key that is not in the encoding of
the suite verifies nothing.
""".
-spec verify_with_label(fuin_suite:t(), binary(), binary(), binary(), binary()) -> boolean().
verify_with_label(Suite, Public, Label, Content, Signature) ->
    fuin_suite:verify(Suite, Public, labeled(Label, Content), Signature).

-doc "EncryptWithLabel, section 5.1.3: HPKE to `Public` with the label and the context as info.".
-spec encrypt_with_label(fuin_suite:t(), binary(), binary(), binary(), binary()) ->
    {ok, KemOutput :: binary(), Ciphertext :: binary()} | {error, invalid_key}.
encrypt_with_label(Suite, Public, Label, Context, Plaintext) ->
    fuin_hpke:seal(Suite, Public, labeled(Label, Context), <<>>, Plaintext).

-doc """
What `encrypt_to/4` takes in place of the label and the context of
`encrypt_with_label/5`, for one suite. For one context and many public keys
it is made once: the context is hashed into it here, not for every key.
""".
-spec encryption_context(fuin_suite:t(), binary(), binary()) -> fuin_hpke:context().
encryption_context(Suite, Label, Context) ->
    fuin_hpke:context(Suite, labeled(Label, Context)).

-doc "EncryptWithLabel with the label and the context from `encryption_context/3`.".
-spec encrypt_to(fuin_suite:t(), binary(), fuin_hpke:context(), binary()) ->
    {ok, KemOutput :: binary(), Ciphertext :: binary()} | {error, invalid_key}.
encrypt_to(Suite, Public, Context, Plaintext) ->
    fuin_hpke:seal_to(Suite, Public, Context, <<>>, Plaintext).

-doc "DecryptWithLabel, section 5.1.3.".
-spec decrypt_with_label(fuin_suite:t(), binary(), binary(), binary(), binary(), binary()) ->
    {ok, binary()} | {error, invalid_key | decrypt}.
decrypt_with_label(Suite, Private, Label, Context, KemOutput, Ciphertext) ->
    fuin_hpke:open(Suite, KemOutput, Private, labeled(Label, Context), <<>>, Ciphertext).

labeled(Label, Content) ->
    <<
        (fuin_codec:encode_vec(<<"MLS 1.0 ", Label/binary>>))/binary,
        (fuin_codec:encode_vec(Content))/binary
    >>.
