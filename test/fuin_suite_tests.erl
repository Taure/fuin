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

check_mac_test_() ->
    [
        ?_test(
            begin
                Mac = fuin_suite:mac(S, ~"key", ~"abc"),
                Size = byte_size(Mac) - 1,
                <<Short:Size/binary, Last>> = Mac,
                ?assert(fuin_suite:check_mac(S, ~"key", ~"abc", Mac)),
                ?assertNot(fuin_suite:check_mac(S, ~"key", ~"abd", Mac)),
                ?assertNot(fuin_suite:check_mac(S, ~"kez", ~"abc", Mac)),
                ?assertNot(fuin_suite:check_mac(S, ~"key", ~"abc", Short)),
                ?assertNot(fuin_suite:check_mac(S, ~"key", ~"abc", <<Mac/binary, 0>>)),
                ?assertNot(fuin_suite:check_mac(S, ~"key", ~"abc", <<>>)),
                ?assertNot(
                    fuin_suite:check_mac(S, ~"key", ~"abc", <<Short/binary, (Last bxor 1)>>)
                )
            end
        )
     || S <- suites()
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

sized_test_() ->
    [{integer_to_list(Id), ?_test(sized(S))} || #{id := Id} = S <- suites()].

sized(S) ->
    Key = binary:copy(<<1>>, fuin_suite:nk(S)),
    Nonce = binary:copy(<<2>>, fuin_suite:nn(S)),
    Sealed = fuin_suite:seal(S, Key, Nonce, <<>>, ~"plaintext"),
    [
        begin
            ?assertError(badarg, fuin_suite:seal(S, K, N, <<>>, ~"plaintext")),
            ?assertError(badarg, fuin_suite:open(S, K, N, <<>>, Sealed))
        end
     || {K, N} <- [
            {<<Key/binary, 0>>, Nonce},
            {binary:part(Key, 0, 15), Nonce},
            {<<>>, Nonce},
            {Key, <<Nonce/binary, 0>>},
            {Key, binary:part(Nonce, 0, 11)},
            {Key, <<>>}
        ]
    ].

no_secret_in_trace_test_() ->
    Secret = ~"SECRETSECRETSECRETSECRETSECRETSE",
    {ok, S} = fuin_suite:find(3),
    Nonce = binary:copy(<<2>>, 12),
    [
        ?_assertMatch(
            {_, Trace} when is_binary(Trace),
            hidden(fuin_vectors:trace(fuin_suite, Function, Args), Secret)
        )
     || {Function, Args} <- [
            {mac, [#{}, Secret, ~"data"]},
            {mac, [S, Secret, not_data]},
            {check_mac, [#{}, Secret, ~"data", ~"tag"]},
            {seal, [#{}, Secret, Nonce, <<>>, ~"plaintext"]},
            {seal, [S, Secret, <<>>, <<>>, ~"plaintext"]},
            {seal, [S, Secret, Nonce, <<>>, not_plaintext]},
            {seal, [S, Secret, Nonce, not_aad, ~"plaintext"]},
            {seal, [S, binary:part(Secret, 0, 31), Nonce, <<>>, ~"plaintext"]},
            {seal, [S, binary:copy(<<1>>, 32), Nonce, <<>>, {not_iodata, Secret}]},
            {open, [#{}, Secret, Nonce, <<>>, binary:copy(<<0>>, 32)]},
            {open, [S, Secret, <<>>, <<>>, binary:copy(<<0>>, 32)]},
            {open, [S, Secret, Nonce, not_aad, binary:copy(<<0>>, 32)]},
            {sign, [#{}, Secret, ~"message"]},
            {sign, [S, Secret, not_a_message]}
        ]
    ].

hidden({Reason, Trace}, Secret) ->
    nomatch = binary:match(Trace, Secret),
    {Reason, Trace}.

encoding_test_() ->
    [
        {integer_to_list(Id), ?_test(encoding(S))}
     || #{id := Id, sig := Sig} = S <- suites(), Sig =/= ed25519, Sig =/= ed448
    ].

encoding(#{sig := Sig} = S) ->
    {<<4, Point/binary>> = Public, Private} = key_pair(Sig),
    Half = byte_size(Point) div 2,
    <<X:Half/binary, Y:Half/binary>> = Point,
    Parity = binary:last(Y) band 1,
    Signature = fuin_suite:sign(S, Private, ~"message"),
    ?assert(fuin_suite:verify(S, Public, ~"message", Signature)),
    ?assertNot(fuin_suite:verify(S, <<(2 + Parity), X/binary>>, ~"message", Signature)),
    ?assertNot(fuin_suite:verify(S, <<(6 + Parity), Point/binary>>, ~"message", Signature)),
    ?assertNot(fuin_suite:verify(S, <<Public/binary, 0>>, ~"message", Signature)),
    ?assertNot(fuin_suite:verify(S, Point, ~"message", Signature)),
    ?assert(fuin_suite:encoded(S, Public)),
    ?assertNot(fuin_suite:encoded(S, <<(2 + Parity), X/binary>>)),
    ?assertNot(fuin_suite:encoded(S, <<(6 + Parity), Point/binary>>)),
    ?assertNot(fuin_suite:encoded(S, <<Public/binary, 0>>)),
    ?assertNot(fuin_suite:encoded(S, Point)),
    ?assertNot(fuin_suite:encoded(S, <<>>)).

eddsa_size_test_() ->
    [
        ?_test(
            begin
                {Public, Private} = key_pair(Sig),
                Signature = fuin_suite:sign(S, Private, ~"message"),
                ?assertEqual(Size, byte_size(Public)),
                ?assert(fuin_suite:verify(S, Public, ~"message", Signature)),
                ?assertNot(fuin_suite:verify(S, <<Public/binary, 0>>, ~"message", Signature)),
                ?assertNot(
                    fuin_suite:verify(S, binary:part(Public, 0, Size - 1), ~"message", Signature)
                )
            end
        )
     || #{sig := Sig} = S <- suites(), {Sig1, Size} <- [{ed25519, 32}, {ed448, 57}], Sig =:= Sig1
    ].

small_order_test_() ->
    P = 1 bsl 255 - 19,
    [
        ?_test(small_order(<<(Y bor (Sign bsl 255)):256/little>>))
     || Y <- [
            0,
            1,
            P - 1,
            P,
            P + 1,
            binary:decode_unsigned(
                binary:decode_hex(
                    ~"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"
                ),
                little
            ),
            binary:decode_unsigned(
                binary:decode_hex(
                    ~"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"
                ),
                little
            )
        ],
        Sign <- [0, 1]
    ].

%% Under a key of small order, OpenSSL takes this one signature for a good
%% share of all messages. Find such a message, then see it refused.
small_order(Key) ->
    {ok, S} = fuin_suite:find(1),
    Forged = <<1, 0:(31 * 8), 0:(32 * 8)>>,
    [Message | _] = [
        M
     || N <- lists:seq(1, 64),
        M <- [integer_to_binary(N)],
        crypto:verify(eddsa, none, M, Forged, [Key, ed25519])
    ],
    ?assertNot(fuin_suite:verify(S, Key, Message, Forged)),
    ?assertNot(fuin_suite:encoded(S, Key)).

out_of_range_test() ->
    {ok, S} = fuin_suite:find(1),
    Forged = <<1, 0:(31 * 8), 0:(32 * 8)>>,
    ?assertNot(fuin_suite:verify(S, <<(1 bsl 255 - 1):256/little>>, ~"message", Forged)),
    ?assertNot(fuin_suite:verify(S, <<(1 bsl 256 - 1):256/little>>, ~"message", Forged)).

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

%% A fresh key pair signs and verifies, and no two are alike.
key_pair_test_() ->
    [
        {integer_to_list(Id), fun() ->
            {ok, Suite} = fuin_suite:find(Id),
            {Public, Private} = fuin_suite:key_pair(Suite),
            {Other, _} = fuin_suite:key_pair(Suite),
            Signature = fuin_suite:sign(Suite, Private, ~"message"),
            ?assert(fuin_suite:verify(Suite, Public, ~"message", Signature)),
            ?assertNot(fuin_suite:verify(Suite, Other, ~"message", Signature)),
            ?assertNotEqual(Public, Other)
        end}
     || Id <- lists:seq(1, 7)
    ].
