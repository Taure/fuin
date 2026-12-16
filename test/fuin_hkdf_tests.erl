-module(fuin_hkdf_tests).

-include_lib("eunit/include/eunit.hrl").

rfc5869_test_() ->
    [
        ?_test(
            begin
                Prk = fuin_hkdf:extract(sha256, hex(Salt), hex(Ikm)),
                ?assertEqual(hex(ExpectedPrk), Prk),
                ?assertEqual(hex(Okm), fuin_hkdf:expand(sha256, Prk, hex(Info), Length))
            end
        )
     || {Ikm, Salt, Info, Length, ExpectedPrk, Okm} <- cases()
    ].

cases() ->
    [
        {
            ~"0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
            ~"000102030405060708090a0b0c",
            ~"f0f1f2f3f4f5f6f7f8f9",
            42,
            ~"077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5",
            <<
                "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf",
                "34007208d5b887185865"
            >>
        },
        {
            <<
                "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
                "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f",
                "404142434445464748494a4b4c4d4e4f"
            >>,
            <<
                "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f",
                "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
                "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf"
            >>,
            <<
                "b0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecf",
                "d0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeef",
                "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff"
            >>,
            82,
            ~"06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244",
            <<
                "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c",
                "59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71",
                "cc30c58179ec3e87c14c01d5c1f3434f1d87"
            >>
        },
        {
            ~"0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
            <<>>,
            <<>>,
            42,
            ~"19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04",
            <<
                "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d",
                "9d201395faa4b61a96c8"
            >>
        }
    ].

empty_salt_test_() ->
    [
        ?_assertEqual(
            fuin_hkdf:extract(Hash, binary:copy(<<0>>, Size), ~"ikm"),
            fuin_hkdf:extract(Hash, <<>>, ~"ikm")
        )
     || {Hash, Size} <- [{sha256, 32}, {sha384, 48}, {sha512, 64}]
    ].

size_test() ->
    ?assertEqual([32, 48, 64], [fuin_hkdf:nh(Hash) || Hash <- [sha256, sha384, sha512]]),
    ?assertEqual(
        [32, 48, 64],
        [byte_size(fuin_hkdf:extract(Hash, ~"salt", ~"ikm")) || Hash <- [sha256, sha384, sha512]]
    ).

length_test() ->
    Prk = fuin_hkdf:extract(sha256, ~"salt", ~"ikm"),
    Longest = fuin_hkdf:expand(sha256, Prk, ~"info", 255 * 32),
    ?assertEqual(<<>>, fuin_hkdf:expand(sha256, Prk, ~"info", 0)),
    ?assertEqual(255 * 32, byte_size(Longest)),
    ?assertEqual(binary:part(Longest, 0, 33), fuin_hkdf:expand(sha256, Prk, ~"info", 33)),
    ?assertError(badarg, fuin_hkdf:expand(sha256, Prk, ~"info", 255 * 32 + 1)),
    ?assertEqual(255 * 64, byte_size(fuin_hkdf:expand(sha512, Prk, ~"info", 255 * 64))),
    ?assertError(badarg, fuin_hkdf:expand(sha512, Prk, ~"info", 255 * 64 + 1)).

hmac_test() ->
    ?assertEqual(
        crypto:mac(hmac, sha256, ~"key", ~"data"), fuin_hkdf:hmac(sha256, ~"key", ~"data")
    ),
    ?assertEqual(
        fuin_hkdf:hmac(sha384, ~"key", ~"data"), fuin_hkdf:extract(sha384, ~"key", ~"data")
    ).

no_secret_in_trace_test_() ->
    Secret = ~"SECRETSECRETSECRETSECRETSECRETSE",
    [
        ?_assertMatch(
            {badarg, Trace} when is_binary(Trace),
            hidden(fuin_vectors:trace(fuin_hkdf, Function, Args), Secret)
        )
     || {Function, Args} <- [
            {hmac, [sha256, Secret, not_data]},
            {hmac, [no_hash, Secret, ~"data"]},
            {extract, [sha256, Secret, not_data]},
            {expand, [sha256, Secret, not_info, 32]},
            {expand, [sha256, Secret, ~"info", 255 * 32 + 1]},
            {expand, [sha256, Secret, ~"info", long]}
        ]
    ].

hidden({Reason, Trace}, Secret) ->
    nomatch = binary:match(Trace, Secret),
    {Reason, Trace}.

hex(Hex) -> binary:decode_hex(Hex).
