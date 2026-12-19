-module(fuin_hpke_tests).

-include_lib("eunit/include/eunit.hrl").

rfc9180_test_() ->
    [
        {
            integer_to_list(maps:get(suite, V)),
            [?_test(derive(V)), ?_test(known(V)), ?_test(tampered(V)), ?_test(exported(V))]
        }
     || V <- vectors()
    ].

derive(#{suite := Id, ikm_e := IkmE, pk_e := PkE, ikm_r := IkmR, pk_r := PkR, sk_r := SkR}) ->
    Suite = suite(Id),
    ?assertEqual({hex(PkR), hex(SkR)}, fuin_hpke:derive_key_pair(Suite, hex(IkmR))),
    {Ephemeral, _} = fuin_hpke:derive_key_pair(Suite, hex(IkmE)),
    ?assertEqual(hex(PkE), Ephemeral),
    ?assertEqual(hex(PkR), fuin_hpke:public(Suite, hex(SkR))).

known(#{suite := Id, sk_r := SkR, enc := Enc, info := Info, aad := Aad, pt := Pt, ct := Ct}) ->
    ?assertEqual(
        {ok, hex(Pt)},
        fuin_hpke:open(suite(Id), hex(Enc), hex(SkR), hex(Info), hex(Aad), hex(Ct))
    ).

tampered(#{suite := Id, sk_r := SkR, enc := Enc, info := Info, aad := Aad, ct := Ct}) ->
    Suite = suite(Id),
    Sealed = hex(Ct),
    Size = byte_size(Sealed) - 1,
    <<Short:Size/binary, Last>> = Sealed,
    ?assertEqual(
        {error, decrypt},
        fuin_hpke:open(Suite, hex(Enc), hex(SkR), <<(hex(Info))/binary, 0>>, hex(Aad), Sealed)
    ),
    ?assertEqual(
        {error, decrypt},
        fuin_hpke:open(Suite, hex(Enc), hex(SkR), hex(Info), <<(hex(Aad))/binary, 0>>, Sealed)
    ),
    ?assertEqual(
        {error, decrypt},
        fuin_hpke:open(Suite, hex(Enc), hex(SkR), hex(Info), hex(Aad), Short)
    ),
    ?assertEqual(
        {error, decrypt},
        fuin_hpke:open(
            Suite, hex(Enc), hex(SkR), hex(Info), hex(Aad), <<Short/binary, (Last bxor 1)>>
        )
    ),
    ?assertEqual(
        {error, decrypt},
        fuin_hpke:open(Suite, hex(Enc), hex(SkR), hex(Info), hex(Aad), <<>>)
    ).

%% The three exports of each vector: no context, one byte, and "TestContext".
exported(#{suite := Id, sk_r := SkR, pk_r := PkR, enc := Enc, info := Info, exports := Exports}) ->
    Suite = suite(Id),
    Contexts = [<<>>, <<0>>, ~"TestContext"],
    ?assertEqual(
        [{ok, hex(Value)} || Value <- Exports],
        [
            fuin_hpke:export_from(Suite, hex(Enc), hex(SkR), hex(Info), Context, 32)
         || Context <- Contexts
        ]
    ),
    {ok, Sent, Secret} = fuin_hpke:export_to(Suite, hex(PkR), ~"info", ~"context", 48),
    ?assertEqual(48, byte_size(Secret)),
    ?assertEqual(
        {ok, Secret}, fuin_hpke:export_from(Suite, Sent, hex(SkR), ~"info", ~"context", 48)
    ),
    ?assertNotEqual(
        {ok, Secret}, fuin_hpke:export_from(Suite, Sent, hex(SkR), ~"other", ~"context", 48)
    ),
    ?assertNotEqual(
        {ok, Secret}, fuin_hpke:export_from(Suite, Sent, hex(SkR), ~"info", ~"other", 48)
    ),
    Zero = binary:copy(<<0>>, byte_size(Sent)),
    ?assertEqual({error, invalid_key}, fuin_hpke:export_to(Suite, Zero, <<>>, <<>>, 32)),
    ?assertEqual(
        {error, invalid_key}, fuin_hpke:export_from(Suite, Zero, hex(SkR), <<>>, <<>>, 32)
    ).

basics_test_() ->
    [
        {integer_to_list(fuin_vectors:int(V, ~"cipher_suite")), ?_test(basics(V))}
     || V <- fuin_vectors:load("crypto-basics")
    ].

basics(V) ->
    T = fuin_vectors:map(V, ~"encrypt_with_label"),
    Suite = fuin_vectors:suite(V),
    Private = fuin_vectors:hex(T, ~"priv"),
    ?assertEqual(fuin_vectors:hex(T, ~"pub"), fuin_hpke:public(Suite, Private)),
    ?assertEqual(
        {ok, fuin_vectors:hex(T, ~"plaintext")},
        fuin_crypto:decrypt_with_label(
            Suite,
            Private,
            fuin_vectors:text(T, ~"label"),
            fuin_vectors:hex(T, ~"context"),
            fuin_vectors:hex(T, ~"kem_output"),
            fuin_vectors:hex(T, ~"ciphertext")
        )
    ).

round_trip_test_() ->
    [{integer_to_list(Id), ?_test(round_trip(suite(Id)))} || Id <- lists:seq(1, 7)].

round_trip(Suite) ->
    {Public, Private} = fuin_hpke:derive_key_pair(Suite, crypto:strong_rand_bytes(66)),
    {ok, Enc, Sealed} = fuin_hpke:seal(Suite, Public, ~"info", ~"aad", ~"plaintext"),
    {ok, Other, Again} = fuin_hpke:seal(Suite, Public, ~"info", ~"aad", ~"plaintext"),
    ?assertEqual(byte_size(Public), byte_size(Enc)),
    ?assertEqual(byte_size(~"plaintext") + 16, byte_size(Sealed)),
    ?assertNotEqual(Enc, Other),
    ?assertNotEqual(Sealed, Again),
    ?assertEqual({ok, ~"plaintext"}, fuin_hpke:open(Suite, Enc, Private, ~"info", ~"aad", Sealed)),
    ?assertEqual({error, decrypt}, fuin_hpke:open(Suite, Other, Private, ~"info", ~"aad", Sealed)).

%% The context of an info, made once, seals to many as `seal/5` does to one.
context_test_() ->
    [{integer_to_list(Id), ?_test(context(suite(Id)))} || Id <- lists:seq(1, 7)].

context(Suite) ->
    Context = fuin_hpke:context(Suite, ~"info"),
    ?assertEqual(Context, fuin_hpke:context(Suite, ~"info")),
    ?assertNotEqual(Context, fuin_hpke:context(Suite, ~"other")),
    [
        begin
            {Public, Private} = fuin_hpke:derive_key_pair(Suite, crypto:strong_rand_bytes(66)),
            {ok, Enc, Sealed} = fuin_hpke:seal_to(Suite, Public, Context, ~"aad", ~"plaintext"),
            ?assertEqual(
                {ok, ~"plaintext"}, fuin_hpke:open(Suite, Enc, Private, ~"info", ~"aad", Sealed)
            ),
            ?assertEqual(
                {error, decrypt}, fuin_hpke:open(Suite, Enc, Private, ~"other", ~"aad", Sealed)
            ),
            ?assertEqual(
                {error, invalid_key}, fuin_hpke:seal_to(Suite, <<>>, Context, ~"aad", ~"plaintext")
            )
        end
     || _ <- [1, 2, 3]
    ],
    %% What is not a context of this suite is refused before the key is
    %% looked at, so a bad key does not get to answer first.
    {Public, _} = fuin_hpke:derive_key_pair(Suite, crypto:strong_rand_bytes(66)),
    #{id := Id} = Suite,
    Other = fuin_hpke:context(suite(Id rem 7 + 1), ~"info"),
    [
        ?assertError(badarg, apply(fuin_hpke, seal_to, [Suite, Key, Not, ~"aad", ~"plaintext"]))
     || Key <- [Public, <<>>],
        Not <- [
            ~"info",
            {context, ~"info"},
            {context, Id, info},
            {context, info},
            {info, ~"info"},
            Other,
            undefined
        ]
    ].

derived_size_test_() ->
    [
        ?_assertEqual(
            {Npk, Nsk}, sizes(fuin_hpke:derive_key_pair(suite(Id), ~"input keying material"))
        )
     || {Id, Npk, Nsk} <- [{1, 32, 32}, {4, 56, 56}, {2, 65, 32}, {7, 97, 48}, {5, 133, 66}]
    ].

external_test_() ->
    [
        ?_assertEqual(
            fuin_vectors:hex(E, ~"external_pub"),
            element(
                1,
                fuin_hpke:derive_key_pair(
                    fuin_vectors:suite(V), fuin_vectors:hex(E, ~"external_secret")
                )
            )
        )
     || V <- fuin_vectors:load("key-schedule"), E <- fuin_vectors:list(V, ~"epochs")
    ].

sizes({Public, Private}) ->
    {byte_size(Public), byte_size(Private)}.

bad_key_test_() ->
    [
        {
            lists:flatten(io_lib:format("~p ~p", [Id, byte_size(Bad)])),
            ?_test(bad_key(suite(Id), Bad))
        }
     || Id <- lists:seq(1, 7), Bad <- bad_keys(suite(Id))
    ].

bad_key(Suite, Bad) ->
    {_, Private} = fuin_hpke:derive_key_pair(Suite, ~"input keying material"),
    ?assertEqual({error, invalid_key}, fuin_hpke:seal(Suite, Bad, ~"info", ~"aad", ~"plaintext")),
    ?assertEqual(
        {error, invalid_key},
        fuin_hpke:open(Suite, Bad, Private, ~"info", ~"aad", binary:copy(<<0>>, 32))
    ).

bad_keys(#{kem := Kem} = Suite) when Kem =:= x25519; Kem =:= x448 ->
    {Public, _} = fuin_hpke:derive_key_pair(Suite, ~"input keying material"),
    Size = byte_size(Public),
    [
        <<>>,
        binary:copy(<<0>>, Size),
        binary:part(Public, 0, Size - 1),
        <<Public/binary, 0>>
    ];
bad_keys(Suite) ->
    {<<4, Point/binary>> = Public, _} = fuin_hpke:derive_key_pair(Suite, ~"input keying material"),
    Size = byte_size(Point),
    Half = Size div 2,
    <<X:Half/binary, Y:Half/binary>> = Point,
    Parity = binary:last(Y) band 1,
    [
        <<>>,
        <<4>>,
        binary:part(Public, 0, Size),
        <<Public/binary, 0>>,
        <<(2 + Parity), X/binary>>,
        <<(6 + Parity), Point/binary>>,
        <<0, Point/binary>>,
        <<4, X/binary, (binary:copy(<<0>>, Half))/binary>>,
        <<4, (binary:copy(<<0>>, Size))/binary>>
    ].

%% One is the smallest scalar a P-curve takes, and its public key is the base
%% point: the one point that, added to itself as often as the scalar of any
%% other key pair says, gives that pair's public key.
least_test_() ->
    [
        fun() ->
            Suite = suite(Id),
            Base = fuin_hpke:public(Suite, <<1:(Size * 8)>>),
            {Public, Private} = fuin_hpke:derive_key_pair(Suite, ~"input keying material"),
            ?assertEqual(
                Public,
                iolist_to_binary([
                    4,
                    crypto:compute_key(ecdh, Base, Private, Curve),
                    binary:part(Public, Size + 1, Size)
                ])
            ),
            ?assertError(invalid_private_key, fuin_hpke:public(Suite, <<0:(Size * 8)>>))
        end
     || {Id, Size, Curve} <- [{2, 32, secp256r1}, {7, 48, secp384r1}]
    ] ++
        [?_assertMatch(<<4, _:132/binary>>, fuin_hpke:public(suite(5), <<1:528>>))].

private_key_test_() ->
    [
        {
            lists:flatten(io_lib:format("~p ~p", [Id, byte_size(Bad)])),
            ?_test(
                begin
                    ?assertError(invalid_private_key, fuin_hpke:public(suite(Id), Bad)),
                    {Public, _} = fuin_hpke:derive_key_pair(suite(Id), ~"input keying material"),
                    {Reason, Trace} = fuin_vectors:trace(fuin_hpke, open, [
                        suite(Id), Public, Bad, ~"info", ~"aad", binary:copy(<<0>>, 32)
                    ]),
                    ?assertEqual(invalid_private_key, Reason),
                    ?assertEqual(nomatch, binary:match(Trace, ~"SECRET"))
                end
            )
        }
     || Id <- lists:seq(1, 7), Bad <- bad_private(suite(Id))
    ].

bad_private(#{kem := Kem} = Suite) when Kem =:= x25519; Kem =:= x448 ->
    {_, Private} = fuin_hpke:derive_key_pair(Suite, ~"input keying material"),
    [<<>>, ~"SECRET", <<Private/binary, 0>>, binary:part(Private, 0, byte_size(Private) - 1)];
bad_private(Suite) ->
    {_, Private} = fuin_hpke:derive_key_pair(Suite, ~"input keying material"),
    Size = byte_size(Private),
    [
        <<>>,
        ~"SECRET",
        binary:copy(<<0>>, Size),
        binary:copy(<<255>>, Size),
        <<0, Private/binary>>,
        binary:part(Private, 1, Size - 1)
    ].

no_secret_in_trace_test_() ->
    Secret = ~"SECRETSECRETSECRETSECRETSECRETSE",
    {Public, _} = fuin_hpke:derive_key_pair(suite(1), ~"input keying material"),
    [
        ?_test(
            begin
                {_, Trace} = fuin_vectors:trace(fuin_hpke, Function, Args),
                ?assertEqual(nomatch, binary:match(Trace, ~"SECRET"))
            end
        )
     || {Function, Args} <- [
            {seal, [#{}, Public, ~"info", ~"aad", Secret]},
            {seal, [suite(1), Public, ~"info", not_aad, Secret]},
            {open, [#{}, Public, Secret, ~"info", ~"aad", binary:copy(<<0>>, 32)]},
            {derive_key_pair, [#{}, Secret]},
            {public, [#{}, Secret]}
        ]
    ].

suite(Id) ->
    {ok, Suite} = fuin_suite:find(Id),
    Suite.

hex(Hex) -> binary:decode_hex(Hex).

vectors() ->
    [
        #{
            suite => 1,
            exports => [
                ~"3853fe2b4035195a573ffc53856e77058e15d9ea064de3e59f4961d0095250ee",
                ~"2e8f0b54673c7029649d4eb9d5e33bf1872cf76d623ff164ac185da9e88c21a5",
                ~"e9e43065102c3836401bed8c3c3c75ae46be1639869391d62c61f1ec7af54931"
            ],
            ikm_e => ~"7268600d403fce431561aef583ee1613527cff655c1343f29812e66706df3234",
            pk_e => ~"37fda3567bdbd628e88668c3c8d7e97d1d1253b6d4ea6d44c150f741f1bf4431",
            ikm_r => ~"6db9df30aa07dd42ee5e8181afdb977e538f5e1fec8a06223f33f7013e525037",
            pk_r => ~"3948cfe0ad1ddb695d780e59077195da6c56506b027329794ab02bca80815c4d",
            sk_r => ~"4612c550263fc8ad58375df3f557aac531d26850903e55a9f23f21d8534e8ac8",
            enc => ~"37fda3567bdbd628e88668c3c8d7e97d1d1253b6d4ea6d44c150f741f1bf4431",
            info => ~"4f6465206f6e2061204772656369616e2055726e",
            aad => ~"436f756e742d30",
            pt => ~"4265617574792069732074727574682c20747275746820626561757479",
            ct =>
                ~"f938558b5d72f1a23810b4be2ab4f84331acc02fc97babc53a52ae8218a355a96d8770ac83d07bea87e13c512a"
        },
        #{
            suite => 3,
            exports => [
                ~"4bbd6243b8bb54cec311fac9df81841b6fd61f56538a775e7c80a9f40160606e",
                ~"8c1df14732580e5501b00f82b10a1647b40713191b7c1240ac80e2b68808ba69",
                ~"5acb09211139c43b3090489a9da433e8a30ee7188ba8b0a9a1ccf0c229283e53"
            ],
            ikm_e => ~"909a9b35d3dc4713a5e72a4da274b55d3d3821a37e5d099e74a647db583a904b",
            pk_e => ~"1afa08d3dec047a643885163f1180476fa7ddb54c6a8029ea33f95796bf2ac4a",
            ikm_r => ~"1ac01f181fdf9f352797655161c58b75c656a6cc2716dcb66372da835542e1df",
            pk_r => ~"4310ee97d88cc1f088a5576c77ab0cf5c3ac797f3d95139c6c84b5429c59662a",
            sk_r => ~"8057991eef8f1f1af18f4a9491d16a1ce333f695d4db8e38da75975c4478e0fb",
            enc => ~"1afa08d3dec047a643885163f1180476fa7ddb54c6a8029ea33f95796bf2ac4a",
            info => ~"4f6465206f6e2061204772656369616e2055726e",
            aad => ~"436f756e742d30",
            pt => ~"4265617574792069732074727574682c20747275746820626561757479",
            ct =>
                ~"1c5250d8034ec2b784ba2cfd69dbdb8af406cfe3ff938e131f0def8c8b60b4db21993c62ce81883d2dd1b51a28"
        },
        #{
            suite => 2,
            exports => [
                ~"5e9bc3d236e1911d95e65b576a8a86d478fb827e8bdfe77b741b289890490d4d",
                ~"6cff87658931bda83dc857e6353efe4987a201b849658d9b047aab4cf216e796",
                ~"d8f1ea7942adbba7412c6d431c62d01371ea476b823eb697e1f6e6cae1dab85a"
            ],
            ikm_e => ~"4270e54ffd08d79d5928020af4686d8f6b7d35dbe470265f1f5aa22816ce860e",
            pk_e =>
                ~"04a92719c6195d5085104f469a8b9814d5838ff72b60501e2c4466e5e67b325ac98536d7b61a1af4b78e5b7f951c0900be863c403ce65c9bfcb9382657222d18c4",
            ikm_r => ~"668b37171f1072f3cf12ea8a236a45df23fc13b82af3609ad1e354f6ef817550",
            pk_r =>
                ~"04fe8c19ce0905191ebc298a9245792531f26f0cece2460639e8bc39cb7f706a826a779b4cf969b8a0e539c7f62fb3d30ad6aa8f80e30f1d128aafd68a2ce72ea0",
            sk_r => ~"f3ce7fdae57e1a310d87f1ebbde6f328be0a99cdbcadf4d6589cf29de4b8ffd2",
            enc =>
                ~"04a92719c6195d5085104f469a8b9814d5838ff72b60501e2c4466e5e67b325ac98536d7b61a1af4b78e5b7f951c0900be863c403ce65c9bfcb9382657222d18c4",
            info => ~"4f6465206f6e2061204772656369616e2055726e",
            aad => ~"436f756e742d30",
            pt => ~"4265617574792069732074727574682c20747275746820626561757479",
            ct =>
                ~"5ad590bb8baa577f8619db35a36311226a896e7342a6d836d8b7bcd2f20b6c7f9076ac232e3ab2523f39513434"
        },
        #{
            suite => 5,
            exports => [
                ~"05e2e5bd9f0c30832b80a279ff211cc65eceb0d97001524085d609ead60d0412",
                ~"fca69744bb537f5b7a1596dbf34eaa8d84bf2e3ee7f1a155d41bd3624aa92b63",
                ~"f389beaac6fcf6c0d9376e20f97e364f0609a88f1bc76d7328e9104df8477013"
            ],
            ikm_e =>
                ~"7f06ab8215105fc46aceeb2e3dc5028b44364f960426eb0d8e4026c2f8b5d7e7a986688f1591abf5ab753c357a5d6f0440414b4ed4ede71317772ac98d9239f70904",
            pk_e =>
                ~"040138b385ca16bb0d5fa0c0665fbbd7e69e3ee29f63991d3e9b5fa740aab8900aaeed46ed73a49055758425a0ce36507c54b29cc5b85a5cee6bae0cf1c21f2731ece2013dc3fb7c8d21654bb161b463962ca19e8c654ff24c94dd2898de12051f1ed0692237fb02b2f8d1dc1c73e9b366b529eb436e98a996ee522aef863dd5739d2f29b0",
            ikm_r =>
                ~"2ad954bbe39b7122529f7dde780bff626cd97f850d0784a432784e69d86eccaade43b6c10a8ffdb94bf943c6da479db137914ec835a7e715e36e45e29b587bab3bf1",
            pk_r =>
                ~"0401b45498c1714e2dce167d3caf162e45e0642afc7ed435df7902ccae0e84ba0f7d373f646b7738bbbdca11ed91bdeae3cdcba3301f2457be452f271fa6837580e661012af49583a62e48d44bed350c7118c0d8dc861c238c72a2bda17f64704f464b57338e7f40b60959480c0e58e6559b190d81663ed816e523b6b6a418f66d2451ec64",
            sk_r =>
                ~"01462680369ae375e4b3791070a7458ed527842f6a98a79ff5e0d4cbde83c27196a3916956655523a6a2556a7af62c5cadabe2ef9da3760bb21e005202f7b2462847",
            enc =>
                ~"040138b385ca16bb0d5fa0c0665fbbd7e69e3ee29f63991d3e9b5fa740aab8900aaeed46ed73a49055758425a0ce36507c54b29cc5b85a5cee6bae0cf1c21f2731ece2013dc3fb7c8d21654bb161b463962ca19e8c654ff24c94dd2898de12051f1ed0692237fb02b2f8d1dc1c73e9b366b529eb436e98a996ee522aef863dd5739d2f29b0",
            info => ~"4f6465206f6e2061204772656369616e2055726e",
            aad => ~"436f756e742d30",
            pt => ~"4265617574792069732074727574682c20747275746820626561757479",
            ct =>
                ~"170f8beddfe949b75ef9c387e201baf4132fa7374593dfafa90768788b7b2b200aafcc6d80ea4c795a7c5b841a"
        }
    ].

valid_test_() ->
    [
        begin
            {ok, Suite} = fuin_suite:find(Id),
            {Public, _} = fuin_hpke:derive_key_pair(Suite, crypto:strong_rand_bytes(64)),
            Size = byte_size(Public),
            [
                ?_assert(fuin_hpke:valid(Suite, Public)),
                ?_assertNot(fuin_hpke:valid(Suite, <<>>)),
                ?_assertNot(fuin_hpke:valid(Suite, binary:part(Public, 0, Size - 1))),
                ?_assertNot(fuin_hpke:valid(Suite, <<Public/binary, 0>>)),
                ?_assertNot(fuin_hpke:valid(Suite, binary:copy(<<0>>, Size))),
                ?_assertNot(fuin_hpke:valid(Suite, binary:copy(<<255>>, Size))),
                ?_assertNot(fuin_hpke:valid(Suite, not_a_key)),
                ?_assertNot(fuin_hpke:valid(Suite, [Public]))
            ]
        end
     || Id <- lists:seq(1, 7)
    ].

%% What `valid/2` says without a scalar multiplication is what `crypto` says
%% with one.
agrees_test_() ->
    [
        begin
            {ok, Suite} = fuin_suite:find(Id),
            {Public, _} = fuin_hpke:derive_key_pair(Suite, crypto:strong_rand_bytes(64)),
            Size = byte_size(Public),
            [
                ?_assertEqual(sealable(Suite, Key), fuin_hpke:valid(Suite, Key))
             || Key <-
                    [Public, binary:copy(<<0>>, Size), <<4, 0:((Size - 1) * 8)>>] ++
                        [flipped(Public, Bit) || Bit <- lists:seq(0, Size * 8 - 9, 37)] ++
                        [crypto:strong_rand_bytes(Size) || _ <- lists:seq(1, 20)] ++
                        [
                            <<4, (crypto:strong_rand_bytes(Size - 1))/binary>>
                         || _ <- lists:seq(1, 20)
                        ]
            ]
        end
     || Id <- [2, 5, 7]
    ].

sealable(Suite, Key) ->
    case fuin_hpke:seal(Suite, Key, ~"info", ~"aad", ~"plaintext") of
        {ok, _, _} -> true;
        {error, invalid_key} -> false
    end.

flipped(Binary, Bit) ->
    <<Before:Bit/bitstring, Value:1, After/bitstring>> = Binary,
    <<Before/bitstring, (1 - Value):1, After/bitstring>>.

off_curve_test_() ->
    [
        begin
            {ok, Suite} = fuin_suite:find(Id),
            {<<4, Point/binary>>, _} = fuin_hpke:derive_key_pair(Suite, ~"seed"),
            Size = byte_size(Point),
            <<X:(Size div 2)/binary, Y:(Size div 2)/binary>> = Point,
            Prime = prime(Curve),
            Lifted = <<(binary:decode_unsigned(X) + Prime):(Size * 4)>>,
            [
                ?_assertNot(fuin_hpke:valid(Suite, <<4, 0:(Size * 8)>>)),
                ?_assertNot(fuin_hpke:valid(Suite, <<4, Y/binary, X/binary>>)),
                ?_assertNot(fuin_hpke:valid(Suite, <<2, X/binary>>)),
                ?_assertNot(fuin_hpke:valid(Suite, <<3, Point/binary>>)),
                ?_assertNot(fuin_hpke:valid(Suite, <<4, Lifted/binary, Y/binary>>)),
                ?_assertNot(sealable(Suite, <<4, Lifted/binary, Y/binary>>))
            ]
        end
     || {Id, Curve} <- [{2, secp256r1}, {5, secp521r1}, {7, secp384r1}]
    ].

prime(secp256r1) -> (1 bsl 256) - (1 bsl 224) + (1 bsl 192) + (1 bsl 96) - 1;
prime(secp384r1) -> (1 bsl 384) - (1 bsl 128) - (1 bsl 96) + (1 bsl 32) - 1;
prime(secp521r1) -> (1 bsl 521) - 1.

%% RFC 7748 reads a coordinate modulo the prime, and X25519 drops the top bit
%% as well. Every other way to write a point is refused, and so is a point of
%% small order: `crypto` gives no shared secret for one.
aliased_test_() ->
    {ok, X25519} = fuin_suite:find(1),
    {ok, X448} = fuin_suite:find(4),
    P25519 = (1 bsl 255) - 19,
    P448 = (1 bsl 448) - (1 bsl 224) - 1,
    {<<Low:31/binary, High>> = Public, _} = fuin_hpke:derive_key_pair(X25519, ~"seed"),
    Small25519 = [
        0,
        1,
        325606250916557431795983626356110631294008115727848805560023387167927233504,
        39382357235489614581723060781553021112529911719440698176882885853963445705823,
        P25519 - 1
    ],
    Small448 = [0, 1, P448 - 1],
    [
        ?_assert(fuin_hpke:valid(X25519, Public)),
        ?_assertNot(fuin_hpke:valid(X25519, <<Low/binary, (High bor 16#80)>>)),
        ?_assertNot(fuin_hpke:valid(X25519, <<(P25519 + 9):256/little>>)),
        ?_assertNot(fuin_hpke:valid(X25519, <<P25519:256/little>>)),
        ?_assertNot(fuin_hpke:valid(X448, <<(P448 + 5):448/little>>)),
        ?_assertNot(fuin_hpke:valid(X448, <<P448:448/little>>))
    ] ++
        [
            [
                ?_assertNot(fuin_hpke:valid(X25519, <<U:256/little>>)),
                ?_assertNot(sealable(X25519, <<U:256/little>>))
            ]
         || U <- Small25519
        ] ++
        [
            [
                ?_assertNot(fuin_hpke:valid(X448, <<U:448/little>>)),
                ?_assertNot(sealable(X448, <<U:448/little>>))
            ]
         || U <- Small448
        ] ++
        [
            [
                ?_assert(fuin_hpke:valid(X25519, <<U:256/little>>)),
                ?_assert(sealable(X25519, <<U:256/little>>))
            ]
         || U <-
                [2, 3, 9, P25519 - 2, P25519 - 3] ++
                    [N + 1 || N <- Small25519, N > 1, N < P25519 - 1]
        ] ++
        [
            [
                ?_assert(fuin_hpke:valid(X448, <<U:448/little>>)),
                ?_assert(sealable(X448, <<U:448/little>>))
            ]
         || U <- [2, 3, 5, P448 - 2, P448 - 3]
        ].
