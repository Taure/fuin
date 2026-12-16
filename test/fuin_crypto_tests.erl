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
