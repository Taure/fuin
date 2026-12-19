-module(fuin_crypto_tests).

-include_lib("eunit/include/eunit.hrl").

vector_test_() ->
    [
        {
            integer_to_list(fuin_vectors:int(V, ~"cipher_suite")),
            [
                ?_test(ref_hash(V)),
                ?_test(expand_with_label(V)),
                ?_test(derive_secret(V)),
                ?_test(derive_tree_secret(V)),
                ?_test(sign_with_label(V)),
                ?_test(encrypt_with_label(V))
            ]
        }
     || V <- fuin_vectors:load("crypto-basics")
    ].

ref_hash(V) ->
    T = fuin_vectors:map(V, ~"ref_hash"),
    ?assertEqual(
        fuin_vectors:hex(T, ~"out"),
        fuin_crypto:ref_hash(
            fuin_vectors:suite(V), fuin_vectors:text(T, ~"label"), fuin_vectors:hex(T, ~"value")
        )
    ).

expand_with_label(V) ->
    T = fuin_vectors:map(V, ~"expand_with_label"),
    ?assertEqual(
        fuin_vectors:hex(T, ~"out"),
        fuin_crypto:expand_with_label(
            fuin_vectors:suite(V),
            fuin_vectors:hex(T, ~"secret"),
            fuin_vectors:text(T, ~"label"),
            fuin_vectors:hex(T, ~"context"),
            fuin_vectors:int(T, ~"length")
        )
    ).

derive_secret(V) ->
    T = fuin_vectors:map(V, ~"derive_secret"),
    ?assertEqual(
        fuin_vectors:hex(T, ~"out"),
        fuin_crypto:derive_secret(
            fuin_vectors:suite(V), fuin_vectors:hex(T, ~"secret"), fuin_vectors:text(T, ~"label")
        )
    ).

derive_tree_secret(V) ->
    T = fuin_vectors:map(V, ~"derive_tree_secret"),
    ?assertEqual(
        fuin_vectors:hex(T, ~"out"),
        fuin_crypto:derive_tree_secret(
            fuin_vectors:suite(V),
            fuin_vectors:hex(T, ~"secret"),
            fuin_vectors:text(T, ~"label"),
            fuin_vectors:int(T, ~"generation"),
            fuin_vectors:int(T, ~"length")
        )
    ).

sign_with_label(V) ->
    T = fuin_vectors:map(V, ~"sign_with_label"),
    Suite = fuin_vectors:suite(V),
    Public = fuin_vectors:hex(T, ~"pub"),
    Label = fuin_vectors:text(T, ~"label"),
    Content = fuin_vectors:hex(T, ~"content"),
    Given = fuin_vectors:hex(T, ~"signature"),
    Made = fuin_crypto:sign_with_label(Suite, fuin_vectors:hex(T, ~"priv"), Label, Content),
    ?assert(fuin_crypto:verify_with_label(Suite, Public, Label, Content, Given)),
    ?assert(fuin_crypto:verify_with_label(Suite, Public, Label, Content, Made)),
    ?assertNot(fuin_crypto:verify_with_label(Suite, Public, <<Label/binary, "x">>, Content, Given)),
    ?assertNot(fuin_crypto:verify_with_label(Suite, Public, Label, <<Content/binary, 0>>, Given)).

encrypt_with_label(V) ->
    T = fuin_vectors:map(V, ~"encrypt_with_label"),
    Suite = fuin_vectors:suite(V),
    Private = fuin_vectors:hex(T, ~"priv"),
    Label = fuin_vectors:text(T, ~"label"),
    Context = fuin_vectors:hex(T, ~"context"),
    Plaintext = fuin_vectors:hex(T, ~"plaintext"),
    KemOutput = fuin_vectors:hex(T, ~"kem_output"),
    Ciphertext = fuin_vectors:hex(T, ~"ciphertext"),
    ?assertEqual(
        {ok, Plaintext},
        fuin_crypto:decrypt_with_label(Suite, Private, Label, Context, KemOutput, Ciphertext)
    ),
    {ok, Enc, Sealed} =
        fuin_crypto:encrypt_with_label(
            Suite, fuin_vectors:hex(T, ~"pub"), Label, Context, Plaintext
        ),
    ?assertEqual(
        {ok, Plaintext},
        fuin_crypto:decrypt_with_label(Suite, Private, Label, Context, Enc, Sealed)
    ),
    {ok, Enc2, Sealed2} =
        fuin_crypto:encrypt_to(
            Suite,
            fuin_vectors:hex(T, ~"pub"),
            fuin_crypto:encryption_context(Suite, Label, Context),
            Plaintext
        ),
    ?assertEqual(
        {ok, Plaintext},
        fuin_crypto:decrypt_with_label(Suite, Private, Label, Context, Enc2, Sealed2)
    ),
    ?assertEqual(
        {error, decrypt},
        fuin_crypto:decrypt_with_label(
            Suite, Private, <<Label/binary, "x">>, Context, KemOutput, Ciphertext
        )
    ),
    ?assertEqual(
        {error, decrypt},
        fuin_crypto:decrypt_with_label(
            Suite, Private, Label, <<Context/binary, 0>>, KemOutput, Ciphertext
        )
    ).

refs_test() ->
    {ok, Suite} = fuin_suite:find(1),
    ?assertEqual(
        fuin_crypto:ref_hash(Suite, ~"MLS 1.0 KeyPackage Reference", ~"value"),
        fuin_crypto:key_package_ref(Suite, ~"value")
    ),
    ?assertEqual(
        fuin_crypto:ref_hash(Suite, ~"MLS 1.0 Proposal Reference", ~"value"),
        fuin_crypto:proposal_ref(Suite, ~"value")
    ).

generation_test() ->
    {ok, Suite} = fuin_suite:find(1),
    Secret = binary:copy(<<1>>, 32),
    ?assertMatch(
        <<_:16/binary>>,
        fuin_crypto:derive_tree_secret(Suite, Secret, ~"key", 16#FFFFFFFF, 16)
    ),
    ?assertError(
        {badmatch, false},
        fuin_crypto:derive_tree_secret(Suite, Secret, ~"key", 16#100000000, 16)
    ),
    ?assertError({badmatch, false}, fuin_crypto:derive_tree_secret(Suite, Secret, ~"key", -1, 16)).

no_secret_in_trace_test_() ->
    Secret = ~"SECRETSECRETSECRETSECRETSECRETSE",
    {ok, Suite} = fuin_suite:find(1),
    [
        ?_test(
            begin
                {_, Trace} = fuin_vectors:trace(fuin_crypto, Function, Args),
                ?assertEqual(nomatch, binary:match(Trace, Secret))
            end
        )
     || {Function, Args} <- [
            {expand_with_label, [#{}, Secret, ~"label", <<>>, 32]},
            {expand_with_label, [Suite, Secret, ~"label", <<>>, 255 * 32 + 1]},
            {derive_secret, [#{}, Secret, ~"label"]},
            {derive_tree_secret, [#{}, Secret, ~"label", 0, 32]},
            {derive_tree_secret, [Suite, Secret, ~"label", 16#100000000, 32]},
            {sign_with_label, [#{}, Secret, ~"label", ~"content"]},
            {decrypt_with_label, [#{}, Secret, ~"label", <<>>, <<>>, <<>>]}
        ]
    ].
