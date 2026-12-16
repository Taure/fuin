-module(fuin_suite_tests).

-include_lib("eunit/include/eunit.hrl").

find_test() ->
    ?assertEqual(
        [
            {1, x25519, sha256, aes_128_gcm, ed25519},
            {2, p256, sha256, aes_128_gcm, p256},
            {3, x25519, sha256, chacha20_poly1305, ed25519},
            {4, x448, sha512, aes_256_gcm, ed448},
            {5, p521, sha512, aes_256_gcm, p521},
            {6, x448, sha512, chacha20_poly1305, ed448},
            {7, p384, sha384, aes_256_gcm, p384}
        ],
        [
            {Id, Kem, Hash, Aead, Sig}
         || #{id := Id, kem := Kem, hash := Hash, aead := Aead, sig := Sig} <- suites()
        ]
    ),
    ?assertEqual(
        [{error, unsupported}, {error, unsupported}, {error, unsupported}],
        [fuin_suite:find(Id) || Id <- [0, 8, 16#0A0A]]
    ).

size_test() ->
    ?assertEqual([32, 32, 32, 64, 64, 64, 48], [fuin_suite:nh(S) || S <- suites()]),
    ?assertEqual([16, 16, 32, 32, 32, 32, 32], [fuin_suite:nk(S) || S <- suites()]),
    ?assertEqual([12, 12, 12, 12, 12, 12, 12], [fuin_suite:nn(S) || S <- suites()]).

hash_test_() ->
    [
        [
            ?_assertEqual(crypto:hash(Hash, ~"abc"), fuin_suite:hash(S, ~"abc")),
            ?_assertEqual(fuin_suite:nh(S), byte_size(fuin_suite:hash(S, ~"abc"))),
            ?_assertEqual(
                crypto:mac(hmac, Hash, ~"key", ~"abc"), fuin_suite:mac(S, ~"key", ~"abc")
            ),
            ?_assertEqual(fuin_suite:nh(S), byte_size(fuin_suite:mac(S, ~"key", ~"abc")))
        ]
     || #{hash := Hash} = S <- suites()
    ].

aead_test_() ->
    [{integer_to_list(Id), ?_test(aead(S))} || #{id := Id} = S <- suites()].

aead(S) ->
    Key = crypto:strong_rand_bytes(fuin_suite:nk(S)),
    Nonce = crypto:strong_rand_bytes(fuin_suite:nn(S)),
    Sealed = fuin_suite:seal(S, Key, Nonce, ~"aad", ~"plaintext"),
    Size = byte_size(Sealed) - 1,
    <<Short:Size/binary, Last>> = Sealed,
    ?assertEqual(byte_size(~"plaintext") + 16, byte_size(Sealed)),
    ?assertEqual({ok, ~"plaintext"}, fuin_suite:open(S, Key, Nonce, ~"aad", Sealed)),
    ?assertEqual({error, decrypt}, fuin_suite:open(S, Key, Nonce, ~"other", Sealed)),
    ?assertEqual({error, decrypt}, fuin_suite:open(S, Key, Nonce, ~"aad", Short)),
    ?assertEqual(
        {error, decrypt},
        fuin_suite:open(S, Key, Nonce, ~"aad", <<Short/binary, (Last bxor 1)>>)
    ),
    ?assertEqual({error, decrypt}, fuin_suite:open(S, Key, Nonce, ~"aad", <<>>)),
    ?assertEqual(
        {error, decrypt},
        fuin_suite:open(S, Key, Nonce, ~"aad", binary:copy(<<0>>, 15))
    ),
    Empty = fuin_suite:seal(S, Key, Nonce, <<>>, <<>>),
    ?assertEqual(16, byte_size(Empty)),
    ?assertEqual({ok, <<>>}, fuin_suite:open(S, Key, Nonce, <<>>, Empty)).

signature_test_() ->
    [{integer_to_list(Id), ?_test(signature(S))} || #{id := Id} = S <- suites()].

signature(#{sig := Sig} = S) ->
    {Public, Private} = key_pair(Sig),
    {Other, _} = key_pair(Sig),
    Signature = fuin_suite:sign(S, Private, ~"message"),
    ?assert(fuin_suite:verify(S, Public, ~"message", Signature)),
    ?assertNot(fuin_suite:verify(S, Public, ~"other", Signature)),
    ?assertNot(fuin_suite:verify(S, Other, ~"message", Signature)),
    ?assertNot(fuin_suite:verify(S, Public, ~"message", <<>>)),
    ?assertNot(fuin_suite:verify(S, Public, ~"message", ~"not a signature")),
    ?assertNot(fuin_suite:verify(S, <<>>, ~"message", Signature)),
    ?assertNot(fuin_suite:verify(S, ~"not a key", ~"message", Signature)).

basics_test_() ->
    [
        {integer_to_list(fuin_vectors:int(V, ~"cipher_suite")), ?_test(basics(V))}
     || V <- fuin_vectors:load("crypto-basics")
    ].

basics(V) ->
    T = fuin_vectors:map(V, ~"sign_with_label"),
    ?assert(
        fuin_crypto:verify_with_label(
            fuin_vectors:suite(V),
            fuin_vectors:hex(T, ~"pub"),
            fuin_vectors:text(T, ~"label"),
            fuin_vectors:hex(T, ~"content"),
            fuin_vectors:hex(T, ~"signature")
        )
    ).

key_pair(ed25519) -> crypto:generate_key(eddsa, ed25519);
key_pair(ed448) -> crypto:generate_key(eddsa, ed448);
key_pair(p256) -> crypto:generate_key(ecdh, secp256r1);
key_pair(p384) -> crypto:generate_key(ecdh, secp384r1);
key_pair(p521) -> crypto:generate_key(ecdh, secp521r1).

suites() ->
    [
        begin
            {ok, Suite} = fuin_suite:find(Id),
            Suite
        end
     || Id <- lists:seq(1, 7)
    ].
