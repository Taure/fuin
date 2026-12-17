-module(fuin_welcome_tests).

-include_lib("eunit/include/eunit.hrl").

%% The `welcome` vectors: open the group secrets with the init key, open the
%% GroupInfo with the joiner secret, check its signature and its confirmation
%% tag.
vector_test_() ->
    Vectors = fuin_vectors:load("welcome"),
    [?_assertEqual(7, length(Vectors)) | [vector(V) || V <- Vectors]].

vector(V) ->
    Suite = fuin_vectors:suite(V),
    {ok, {key_package, KeyPackage}} = fuin_decode:message(fuin_vectors:hex(V, ~"key_package")),
    {ok, {welcome, Welcome}} = fuin_decode:message(fuin_vectors:hex(V, ~"welcome")),
    InitPrivate = fuin_vectors:hex(V, ~"init_priv"),
    Zero = fuin_key_schedule:psk_secret(Suite, []),
    {ok, #{joiner_secret := Joiner, psks := []}} =
        fuin_welcome:open(Suite, Welcome, KeyPackage, InitPrivate),
    {ok, #{group_context := Context, confirmation_tag := Tag} = GroupInfo} =
        fuin_welcome:info(Suite, Welcome, Joiner, Zero),
    #{confirmation := Key} = fuin_key_schedule:epoch(
        Suite, Joiner, Zero, fuin_encode:group_context(Context)
    ),
    #{confirmed_transcript_hash := Confirmed} = Context,
    [
        ?_assertEqual(ok, fuin_key_package:check(Suite, KeyPackage, fuin_leaf_node:no_rules())),
        ?_assertEqual(
            maps:get(init_key, KeyPackage), fuin_hpke:public(Suite, InitPrivate)
        ),
        ?_assert(fuin_welcome:verify(Suite, fuin_vectors:hex(V, ~"signer_pub"), GroupInfo)),
        ?_assert(fuin_key_schedule:check_confirmation_tag(Suite, Key, Confirmed, Tag)),
        ?_assertEqual(
            fuin_vectors:hex(V, ~"welcome"), fuin_encode:message({welcome, Welcome})
        )
    ].

suite(Id) ->
    {ok, Suite} = fuin_suite:find(Id),
    Suite.

member(Suite, Name) ->
    fuin_key_package:new(Suite, fuin_suite:key_pair(Suite), Name, {0, 1 bsl 40}).

info(Suite) ->
    Size = fuin_suite:nh(Suite),
    #{
        group_context => #{
            version => 1,
            cipher_suite => maps:get(id, Suite),
            group_id => ~"group",
            epoch => 3,
            tree_hash => binary:copy(<<1>>, Size),
            confirmed_transcript_hash => binary:copy(<<2>>, Size),
            extensions => []
        },
        extensions => [{2, ~"a tree"}],
        confirmation_tag => binary:copy(<<3>>, Size),
        signer => 4,
        signature => ~"replaced"
    }.

%% What is sealed for two new members comes out for each, and for nobody else.
round_test_() ->
    [{integer_to_list(Id), ?_test(sealed(suite(Id)))} || Id <- lists:seq(1, 7)].

sealed(Suite) ->
    Size = fuin_suite:nh(Suite),
    {Public, Private} = fuin_suite:key_pair(Suite),
    GroupInfo = fuin_welcome:sign(Suite, Private, info(Suite)),
    ?assert(fuin_welcome:verify(Suite, Public, GroupInfo)),
    ?assertNot(fuin_welcome:verify(Suite, Public, GroupInfo#{signer := 5})),
    ?assertNot(fuin_welcome:verify(Suite, Public, GroupInfo#{confirmation_tag := ~"other"})),
    ?assertNot(fuin_welcome:verify(Suite, Public, GroupInfo#{extensions := []})),
    ?assertNot(fuin_welcome:verify(Suite, Public, info(Suite))),
    {Stranger, _} = fuin_suite:key_pair(Suite),
    ?assertNot(fuin_welcome:verify(Suite, Stranger, GroupInfo)),
    {First, #{init := FirstInit}} = member(Suite, ~"b"),
    {Second, #{init := SecondInit}} = member(Suite, ~"c"),
    {Third, #{init := ThirdInit}} = member(Suite, ~"d"),
    Joiner = crypto:strong_rand_bytes(Size),
    Path = crypto:strong_rand_bytes(Size),
    Psks = [{external, ~"id", crypto:strong_rand_bytes(Size)}],
    PskSecret = crypto:strong_rand_bytes(Size),
    Welcome = fuin_welcome:seal(
        Suite, GroupInfo, Joiner, PskSecret, Psks, [{First, Path}, {Second, undefined}]
    ),
    {ok, {welcome, Decoded}} = fuin_decode:message(fuin_encode:message({welcome, Welcome})),
    ?assertEqual(Welcome, Decoded),
    ?assertMatch(#{secrets := [_, _]}, Welcome),
    ?assertEqual(
        {ok, #{joiner_secret => Joiner, path_secret => Path, psks => Psks}},
        fuin_welcome:open(Suite, Welcome, First, FirstInit)
    ),
    ?assertEqual(
        {ok, #{joiner_secret => Joiner, path_secret => undefined, psks => Psks}},
        fuin_welcome:open(Suite, Welcome, Second, SecondInit)
    ),
    ?assertEqual({error, not_for_me}, fuin_welcome:open(Suite, Welcome, Third, ThirdInit)),
    ?assertEqual({error, decrypt}, fuin_welcome:open(Suite, Welcome, First, SecondInit)),
    ?assertEqual({ok, GroupInfo}, fuin_welcome:info(Suite, Welcome, Joiner, PskSecret)),
    ?assertEqual(
        {error, decrypt},
        fuin_welcome:info(Suite, Welcome, Joiner, fuin_key_schedule:psk_secret(Suite, []))
    ),
    ?assertEqual({error, decrypt}, fuin_welcome:info(Suite, Welcome, Path, PskSecret)),
    #{encrypted_group_info := <<Byte, Rest/binary>>, secrets := [Mine, Theirs]} = Welcome,
    Changed = Welcome#{encrypted_group_info := <<(Byte bxor 1), Rest/binary>>},
    ?assertEqual({error, decrypt}, fuin_welcome:info(Suite, Changed, Joiner, PskSecret)),
    ?assertEqual({error, decrypt}, fuin_welcome:open(Suite, Changed, First, FirstInit)),
    Swapped = Welcome#{
        secrets := [
            Mine#{encrypted_group_secrets := maps:get(encrypted_group_secrets, Theirs)}, Theirs
        ]
    },
    ?assertEqual({error, decrypt}, fuin_welcome:open(Suite, Swapped, First, FirstInit)),
    ?assertMatch({ok, _}, fuin_welcome:open(Suite, Swapped, Second, SecondInit)),
    ?assertEqual(
        {error, not_for_me},
        fuin_welcome:open(Suite, Welcome#{secrets := []}, First, FirstInit)
    ),
    Other = Welcome#{cipher_suite := (maps:get(id, Suite) rem 7) + 1},
    ?assertEqual({error, cipher_suite}, fuin_welcome:open(Suite, Other, First, FirstInit)),
    ?assertEqual({error, cipher_suite}, fuin_welcome:open(Suite, Other, Third, ThirdInit)).

%% A Welcome whose group secrets do not decode is malformed, not a crash.
malformed_test() ->
    Suite = suite(1),
    {KeyPackage, #{init := Init}} = member(Suite, ~"b"),
    GroupInfo = info(Suite),
    Joiner = crypto:strong_rand_bytes(32),
    Zero = fuin_key_schedule:psk_secret(Suite, []),
    #{encrypted_group_info := Encrypted} =
        Welcome = fuin_welcome:seal(Suite, GroupInfo, Joiner, Zero, [], [{KeyPackage, undefined}]),
    {ok, KemOutput, Ciphertext} = fuin_crypto:encrypt_with_label(
        Suite, maps:get(init_key, KeyPackage), ~"Welcome", Encrypted, ~"not group secrets"
    ),
    Odd = Welcome#{
        secrets := [
            #{
                new_member => fuin_key_package:ref(Suite, KeyPackage),
                encrypted_group_secrets => {KemOutput, Ciphertext}
            }
        ]
    },
    ?assertEqual({error, malformed}, fuin_welcome:open(Suite, Odd, KeyPackage, Init)),
    Key = fuin_crypto:expand_with_label(
        Suite, fuin_key_schedule:welcome(Suite, Joiner, Zero), ~"key", <<>>, 16
    ),
    Nonce = fuin_crypto:expand_with_label(
        Suite, fuin_key_schedule:welcome(Suite, Joiner, Zero), ~"nonce", <<>>, 12
    ),
    Junk = fuin_suite:seal(Suite, Key, Nonce, <<>>, ~"not a group info"),
    ?assertEqual(
        {error, malformed},
        fuin_welcome:info(Suite, Welcome#{encrypted_group_info := Junk}, Joiner, Zero)
    ).

%% Joiner secrets, path secrets and private keys go in, and nothing of a call
%% that fails comes out.
bare_test_() ->
    Suite = suite(1),
    {KeyPackage, #{init := Init, signature := Signature}} = member(Suite, ~"b"),
    GroupInfo = info(Suite),
    Secret = crypto:strong_rand_bytes(32),
    Welcome = fuin_welcome:seal(Suite, GroupInfo, Secret, Secret, [], [{KeyPackage, Secret}]),
    [
        ?_assertEqual(badarg, fuin_vectors:bare(fuin_welcome, Function, Args))
     || {Function, Args} <- [
            {sign, [#{}, Signature, GroupInfo]},
            {sign, [Suite, not_a_key, GroupInfo]},
            {sign, [Suite, ~"short", GroupInfo]},
            {sign, [Suite, Signature, #{}]},
            {seal, [#{}, GroupInfo, Secret, Secret, [], [{KeyPackage, Secret}]]},
            {seal, [Suite, #{}, Secret, Secret, [], [{KeyPackage, Secret}]]},
            {seal, [Suite, GroupInfo, not_a_secret, Secret, [], [{KeyPackage, Secret}]]},
            {seal, [Suite, GroupInfo, Secret, not_a_secret, [], [{KeyPackage, Secret}]]},
            {seal, [Suite, GroupInfo, Secret, Secret, not_a_list, [{KeyPackage, Secret}]]},
            {seal, [Suite, GroupInfo, Secret, Secret, [], [{#{}, Secret}]]},
            {seal, [Suite, GroupInfo, Secret, Secret, [], [{KeyPackage, not_a_secret}]]},
            {seal, [
                Suite, GroupInfo, Secret, Secret, [], [{KeyPackage#{init_key := <<0:256>>}, Secret}]
            ]},
            {open, [#{}, Welcome, KeyPackage, Init]},
            {open, [Suite, #{}, KeyPackage, Init]},
            {open, [Suite, Welcome, #{}, Init]},
            {open, [Suite, Welcome, KeyPackage, not_a_key]},
            {open, [Suite, Welcome, KeyPackage, ~"short"]},
            {info, [#{}, Welcome, Secret, Secret]},
            {info, [Suite, #{}, Secret, Secret]},
            {info, [Suite, Welcome, not_a_secret, Secret]},
            {info, [Suite, Welcome, Secret, not_a_secret]}
        ]
    ].
