-module(fuin_fuzz_tests).
-moduledoc """
Input made at random, held against one rule: what comes from outside gives
`{ok, _}` or `{error, Reason}` with a reason of `t:fuin_group:reason/0`, and
nothing raises.

Four ways in:

- `bytes`: bytes of every struct, damaged, to the decoders;
- `outside`: messages of a group, damaged, to a member, a joiner and someone
  who comes in from outside;
- `inside`: proposals and commits that a member damaged and then signed;
- `trees`: a GroupInfo and a Welcome from a member who changed the tree and
  made everything else fit it.

`FUIN_FUZZ_ROUNDS` is how many inputs each way gets on each suite, and
`FUIN_FUZZ_SEED` picks the choices. The keys are new on every run, so a run
that fails writes what it failed on to `_build/fuzz/`.
""".

-include_lib("eunit/include/eunit.hrl").

%% Reached through `apply/3`, which keeps what they raise.
-export([decode/2, encode/2, welcome/4]).

-define(SUITES, [1, 2, 3, 4, 5, 6, 7]).
-define(TIMEOUT, 86400).

rounds() -> number("FUIN_FUZZ_ROUNDS", 40).

seed() -> number("FUIN_FUZZ_SEED", 1).

number(Name, Default) ->
    case os:getenv(Name) of
        false -> Default;
        Value -> list_to_integer(Value)
    end.

%% Damaged bytes to a decoder: what it takes has one encoding, the rest is
%% malformed.
bytes_test_() ->
    {timeout, ?TIMEOUT, fun() ->
        _ = rand:seed(exsss, {seed(), 0, 1}),
        Seeds = fuin_wire_cases:some(2) ++ parts(),
        Pool = [Bytes || {_, _, Bytes} <- Seeds],
        Failed = [
            {Field, Found}
         || {Field, Kind, Bytes} <- Seeds,
            _ <- lists:seq(1, rounds() * 5),
            Found <- decoded(Kind, damaged(Bytes, Pool))
        ],
        told(bytes, 0),
        ?assertEqual([], Failed)
    end}.

%% The structs that only travel inside others.
parts() ->
    {ok, Suite} = fuin_suite:find(1),
    {KeyPackage, _} = member(Suite, ~"a"),
    [Group | _] = grown(Suite, [~"a", ~"b"]),
    {group_info, Info} = fuin_group:group_info(Group, #{}),
    #{leaf_node := Leaf} = KeyPackage,
    #{group_context := Context} = Info,
    Auth = #{signature => ~"signature", confirmation_tag => undefined},
    [
        {~"key_package", key_package, fuin_encode:key_package(KeyPackage)},
        {~"leaf_node", leaf_node, fuin_encode:leaf_node(Leaf)},
        {~"group_info", group_info, fuin_encode:group_info(Info)},
        {~"group_context", group_context, fuin_encode:group_context(Context)},
        {~"sender_data", sender_data, <<1:32, 2:32, "abcd">>},
        {
            ~"private_content",
            {private_content, application},
            fuin_encode:private_content({application, ~"data"}, Auth, 4)
        },
        {
            ~"private_content",
            {private_content, proposal},
            fuin_encode:private_content({proposal, {remove, 1}}, Auth, 0)
        }
    ].

decoded(Kind, Bytes) ->
    case called(?MODULE, decode, [Kind, Bytes]) of
        {ok, Term} ->
            case called(?MODULE, encode, [Kind, Term]) of
                Bytes -> [];
                Other -> [{rewritten, Kind, binary:encode_hex(Bytes), Other}]
            end;
        {ok, _, _} ->
            [];
        {error, malformed} ->
            [];
        Other ->
            [{Kind, binary:encode_hex(Bytes), Other}]
    end.

-spec decode(dynamic(), binary()) -> dynamic().
decode(key_package, Bytes) -> fuin_decode:key_package(Bytes);
decode(leaf_node, Bytes) -> fuin_decode:leaf_node(Bytes);
decode(group_info, Bytes) -> fuin_decode:group_info(Bytes);
decode(group_context, Bytes) -> fuin_decode:group_context(Bytes);
decode(sender_data, Bytes) -> fuin_decode:sender_data(Bytes);
decode({private_content, Type}, Bytes) -> fuin_decode:private_content(Type, Bytes);
decode(Kind, Bytes) -> fuin_wire_cases:decode(Kind, Bytes).

-spec encode(dynamic(), dynamic()) -> dynamic().
encode(key_package, Term) -> fuin_encode:key_package(Term);
encode(leaf_node, Term) -> fuin_encode:leaf_node(Term);
encode(group_info, Term) -> fuin_encode:group_info(Term);
encode(group_context, Term) -> fuin_encode:group_context(Term);
encode(sender_data, Term) -> fuin_encode:sender_data(Term);
encode(Kind, Term) -> fuin_wire_cases:encode(Kind, Term).

%% Messages of a group, damaged on the way: to a member, to the one a Welcome
%% is for, and to someone who comes in by a GroupInfo. Nothing that was
%% changed is taken, but a Welcome, which holds what is for others too.
outside_test_() ->
    [
        {timeout, ?TIMEOUT,
            {integer_to_list(Id), fun() ->
                _ = rand:seed(exsss, {seed(), Id, 2}),
                {ok, Suite} = fuin_suite:find(Id),
                Reasons = reasons(),
                [A, B, _] = grown(Suite, [~"a", ~"b", ~"c"]),
                {NewKeyPackage, NewPrivate} = New = member(Suite, ~"d"),
                Outsider = member(Suite, ~"e"),
                {ok, Public, A1} = fuin_group:propose(A, {remove, 2}, #{wire => public_message}),
                {ok, Private, A2} = fuin_group:propose(A1, update, #{}),
                {ok, Sealed, A3} = fuin_group:seal(A2, ~"hello", #{}),
                {ok, #{commit := Commit, welcome := {welcome, _} = Welcome}, _} = fuin_group:commit(
                    A3, #{
                        proposals => [{add, NewKeyPackage}], wire => public_message
                    }
                ),
                {ok, #{commit := Hidden}, _} = fuin_group:commit(A3, #{}),
                Info = fuin_group:group_info(B, #{}),
                Seeds = [
                    fuin_encode:message(Message)
                 || Message <- [
                        Public,
                        Private,
                        Sealed,
                        Commit,
                        Hidden,
                        Welcome,
                        Info,
                        {key_package, NewKeyPackage}
                    ]
                ],
                Failed = [
                    Found
                 || Seed <- Seeds,
                    Round <- lists:seq(1, rounds()),
                    Found <- arrived(
                        {outside, Id, Round}, Reasons, B, New, Outsider, Seeds, damaged(Seed, Seeds)
                    )
                ],
                told(outside, Id),
                ?assertEqual([], Failed),
                {ok, {welcome, Whole}} = fuin_decode:message(fuin_encode:message(Welcome)),
                ?assertMatch({ok, _}, fuin_group:join(Whole, NewKeyPackage, NewPrivate, #{}))
            end}}
     || Id <- ?SUITES
    ].

%% The end of one message put after nothing of another is that message,
%% whole: what is one of the messages again is not damaged.
arrived(Where, Reasons, Member, {KeyPackage, Private}, {Other, OthersPrivate}, Seeds, Bytes) ->
    Calls =
        case lists:member(Bytes, Seeds) orelse fuin_decode:message(Bytes) of
            true ->
                [];
            {error, malformed} ->
                [];
            {ok, {welcome, Welcome}} ->
                [{free, fuin_group, join, [Welcome, KeyPackage, Private, #{}]}];
            {ok, {group_info, Info}} ->
                [{strict, fuin_group, enter, [Info, Other, OthersPrivate, #{}]}];
            {ok, {key_package, Changed}} ->
                [{strict, fuin_group, commit, [Member, #{proposals => [{add, Changed}]}]}];
            {ok, Message} ->
                [
                    {strict, fuin_group, handle, [Member, Message, Opts]}
                 || Opts <- [#{}, #{external => join}]
                ]
        end,
    [
        Found
     || {Rule, Module, Function, Args} <- Calls,
        Found <- held(Where, Rule, Reasons, Module, Function, Args)
    ].

%% What a member can send that this library would not make: the bytes of a
%% proposal or a commit, damaged, then signed and tagged as its own. A
%% proposal that is taken does not split the group: the next commit either
%% holds it or leaves it out, and a third member follows.
inside_test_() ->
    [
        {timeout, ?TIMEOUT,
            {integer_to_list(Id), fun() ->
                _ = rand:seed(exsss, {seed(), Id, 3}),
                {ok, Suite} = fuin_suite:find(Id),
                Reasons = reasons(),
                [A, B, C, _] = grown(Suite, [~"a", ~"b", ~"c", ~"d"]),
                {NewKeyPackage, _} = member(Suite, ~"e"),
                Seeds = [{proposal, Bytes} || Bytes <- proposals(Suite, B, NewKeyPackage)],
                Commits = [{commit, Bytes} || Bytes <- commits(B, NewKeyPackage)],
                Pool = [Bytes || {_, Bytes} <- Seeds ++ Commits],
                Failed = [
                    Found
                 || {Kind, Bytes} <- Seeds ++ Commits,
                    Round <- lists:seq(1, rounds()),
                    Found <- sent({inside, Id, Round}, Reasons, A, B, C, Kind, damaged(Bytes, Pool))
                ],
                told(inside, Id),
                ?assertEqual([], Failed)
            end}}
     || Id <- ?SUITES
    ].

proposals(Suite, Group, KeyPackage) ->
    #{signature_key := SignatureKey} = inside(Group),
    Me = fuin_group:me(Group),
    [Mine] = [Leaf || {Index, Leaf} <- fuin_group:members(Group), Index =:= Me],
    {Fresh, _} = fuin_hpke:derive_key_pair(Suite, crypto:strong_rand_bytes(32)),
    Update = fuin_leaf_node:sign(
        Suite,
        SignatureKey,
        Mine#{source := update, encryption_key := Fresh},
        {fuin_group:id(Group), Me}
    ),
    Nonce = crypto:strong_rand_bytes(fuin_suite:nh(Suite)),
    [
        fuin_encode:proposal(Proposal)
     || Proposal <- [
            {add, KeyPackage},
            {update, Update},
            {remove, 2},
            {psk, {external, ~"id", Nonce}},
            {psk, {resumption, application, fuin_group:id(Group), 1, Nonce}},
            {group_context_extensions, []},
            {external_init, ~"kem output"}
        ]
    ].

commits(Group, KeyPackage) ->
    [
        begin
            {ok, #{commit := {public_message, #{content := #{content := {commit, Commit}}}}}, _} =
                fuin_group:commit(Group, Opts#{wire => public_message}),
            fuin_encode:commit(Commit)
        end
     || Opts <- [
            #{},
            #{proposals => [{add, KeyPackage}, {remove, 2}]},
            #{proposals => [{add, KeyPackage}], path => false},
            #{proposals => [{psk, ~"id"}], psks => #{~"id" => ~"a pre-shared key"}}
        ]
    ].

sent(Where, Reasons, A, B, C, Kind, Bytes) ->
    Known = #{psks => #{~"id" => ~"a pre-shared key"}},
    case decode(Kind, Bytes) of
        {error, malformed} ->
            [];
        {ok, Content} ->
            Message = forged(B, {Kind, Content}),
            case called(fuin_group, handle, [A, Message, Known]) of
                {ok, {proposal, _, _}, A1} ->
                    followed(Where, Reasons, A1, C, Message, Known);
                _ ->
                    held(Where, free, Reasons, fuin_group, handle, [A, Message, Known])
            end
    end.

followed(Where, Reasons, A, C, Message, Known) ->
    case called(fuin_group, handle, [C, Message, Known]) of
        {ok, {proposal, _, _}, C1} ->
            case called(fuin_group, commit, [A, Known]) of
                {ok, #{commit := Commit}, _} ->
                    case called(fuin_group, handle, [C1, wire(Commit), Known]) of
                        {ok, {commit, _}, _} -> [];
                        {ok, {removed, _}, _} -> [];
                        Other -> kept(Where, {split, Other}, [A, C1, Message])
                    end;
                _ ->
                    held(Where, free, Reasons, fuin_group, commit, [A, Known])
            end;
        Other ->
            kept(Where, {uneven, Other}, [A, C, Message])
    end.

%% A member who changes the tree and makes the rest fit: the tree hash, the
%% confirmation tag, the signature of the GroupInfo and the Welcome. A group
%% that comes out of it works.
trees_test_() ->
    [
        {timeout, ?TIMEOUT,
            {integer_to_list(Id), fun() ->
                _ = rand:seed(exsss, {seed(), Id, 4}),
                {ok, Suite} = fuin_suite:find(Id),
                Reasons = reasons(),
                Five = grown(Suite, [~"a", ~"b", ~"c", ~"d", ~"e"]),
                Four = moved(Five, 1, #{proposals => [{remove, 3}]}),
                {NewKeyPackage, _} = New = member(Suite, ~"f"),
                [B | _] = moved(Four, 2, #{proposals => [{add, NewKeyPackage}], path => false}),
                Outsider = member(Suite, ~"g"),
                Nodes = fuin_group:tree(B),
                ?assertEqual([], planted({trees, Id, 0}, Reasons, Suite, B, New, Outsider, Nodes)),
                ?assertMatch(
                    {ok, _},
                    fuin_group:join(
                        welcome(Suite, B, New, Nodes), NewKeyPackage, element(2, New), #{}
                    )
                ),
                Failed = [
                    Found
                 || Round <- lists:seq(1, rounds() * 4),
                    Found <- planted(
                        {trees, Id, Round}, Reasons, Suite, B, New, Outsider, reshaped(Nodes)
                    )
                ],
                told(trees, Id),
                ?assertEqual([], Failed)
            end}}
     || Id <- ?SUITES
    ].

planted(Where, Reasons, Suite, Group, {KeyPackage, Private} = New, {Other, OthersPrivate}, Nodes) ->
    case called(?MODULE, welcome, [Suite, Group, New, Nodes]) of
        {raised, _, _} ->
            [];
        Welcome ->
            Info = info(Suite, Group, Nodes, crypto:strong_rand_bytes(fuin_suite:nh(Suite))),
            held(Where, works, Reasons, fuin_group, join, [Welcome, KeyPackage, Private, #{}]) ++
                held(Where, works, Reasons, fuin_group, enter, [Info, Other, OthersPrivate, #{}])
    end.

-spec welcome(fuin_suite:t(), fuin_group:t(), dynamic(), dynamic()) -> dynamic().
welcome(Suite, Group, {KeyPackage, _}, Nodes) ->
    Joiner = crypto:strong_rand_bytes(fuin_suite:nh(Suite)),
    fuin_welcome:seal(
        Suite,
        info(Suite, Group, Nodes, Joiner),
        Joiner,
        fuin_key_schedule:psk_secret(Suite, []),
        [],
        [{KeyPackage, undefined}]
    ).

%% The GroupInfo of the group with another tree in it, and what a joiner
%% checks made to fit that tree.
-spec info(fuin_suite:t(), fuin_group:t(), dynamic(), binary()) -> dynamic().
info(Suite, Group, Nodes, Joiner) ->
    #{signature_key := SignatureKey} = inside(Group),
    {group_info, #{group_context := Context, extensions := Carried} = Info} =
        fuin_group:group_info(Group, #{}),
    #{confirmed_transcript_hash := Confirmed, tree_hash := Before} = Context,
    TreeHash =
        case fuin_tree:from_nodes(Nodes) of
            {ok, Tree} -> fuin_tree:hash(Suite, Tree);
            {error, _} -> Before
        end,
    Context1 = Context#{tree_hash := TreeHash},
    #{confirmation := Key} = fuin_key_schedule:epoch(
        Suite, Joiner, fuin_key_schedule:psk_secret(Suite, []), fuin_encode:group_context(Context1)
    ),
    fuin_welcome:sign(Suite, SignatureKey, Info#{
        group_context := Context1,
        extensions := [
            case Type of
                2 -> {2, fuin_encode:ratchet_tree(Nodes)};
                _ -> {Type, Data}
            end
         || {Type, Data} <- Carried
        ],
        confirmation_tag := fuin_key_schedule:confirmation_tag(Suite, Key, Confirmed)
    }).

%% A tree that is not the group's: nodes blanked, moved, copied, cut off and
%% added, and parents that say something else.
-spec reshaped(dynamic()) -> dynamic().
reshaped(Nodes) ->
    reshaped(Nodes, rand:uniform(3)).

reshaped(Nodes, 0) ->
    Nodes;
reshaped(Nodes, Left) ->
    Count = length(Nodes),
    At = rand:uniform(Count),
    To = rand:uniform(Count),
    Changed =
        case rand:uniform(9) of
            1 -> placed(Nodes, At, undefined);
            2 -> placed(Nodes, To, lists:nth(At, Nodes));
            3 -> placed(placed(Nodes, To, lists:nth(At, Nodes)), At, lists:nth(To, Nodes));
            4 -> lists:sublist(Nodes, At);
            5 -> Nodes ++ lists:sublist(Nodes, At);
            6 -> Nodes ++ lists:duplicate(rand:uniform(4), undefined) ++ [lists:nth(At, Nodes)];
            7 -> placed(Nodes, At, parent(Nodes, lists:nth(At, Nodes)));
            8 -> placed(Nodes, At, parent(Nodes, {parent, any(Nodes)}));
            9 -> rewritten(Nodes)
        end,
    reshaped(Changed, Left - 1).

placed(Nodes, At, Node) ->
    lists:sublist(Nodes, At - 1) ++ [Node | lists:nthtail(At, Nodes)].

%% A parent of the tree, or one made up.
any(Nodes) ->
    case [Parent || {parent, Parent} <- Nodes] of
        [] ->
            #{encryption_key => ~"key", parent_hash => <<>>, unmerged_leaves => []};
        Parents ->
            lists:nth(rand:uniform(length(Parents)), Parents)
    end.

parent(Nodes, {parent, Parent}) ->
    Leaves = (length(Nodes) + 1) div 2,
    {parent,
        case rand:uniform(5) of
            1 ->
                Parent#{
                    unmerged_leaves := [
                        rand:uniform(Leaves + 2) - 1
                     || _ <- lists:seq(1, rand:uniform(4))
                    ]
                };
            2 ->
                Parent#{unmerged_leaves := lists:seq(0, Leaves - 1)};
            3 ->
                Parent#{unmerged_leaves := []};
            4 ->
                Parent#{parent_hash := maps:get(parent_hash, any(Nodes))};
            5 ->
                Parent#{encryption_key := maps:get(encryption_key, any(Nodes))}
        end};
parent(_, Node) ->
    Node.

rewritten(Nodes) ->
    Bytes = fuin_encode:ratchet_tree(Nodes),
    case fuin_decode:ratchet_tree(damaged(Bytes, [Bytes])) of
        {ok, Changed} -> Changed;
        {error, malformed} -> Nodes
    end.

%% One call held against the rule. `strict`: nothing is taken. `works`: a
%% group that comes back can be used.
held(Where, Rule, Reasons, Module, Function, Args) ->
    case called(Module, Function, Args) of
        {error, Reason} ->
            case lists:member(Reason, Reasons) of
                true -> [];
                false -> kept(Where, {reason, Function, Reason}, Args)
            end;
        {raised, Class, Reason} ->
            kept(Where, {raised, Function, Class, Reason}, Args);
        Taken when Rule =:= strict ->
            kept(Where, {taken, Function, element(1, Taken)}, Args);
        Taken when Rule =:= works ->
            Group = element(tuple_size(Taken), Taken),
            [
                Found
             || {Next, More} <- [
                    {members, [Group]},
                    {tree, [Group]},
                    {group_info, [Group, #{}]},
                    {seal, [Group, ~"data", #{}]},
                    {propose, [Group, update, #{}]},
                    {commit, [Group, #{}]},
                    {commit, [Group, #{proposals => [{remove, other(Group)}]}]}
                ],
                Found <- used(Where, Reasons, Next, More, Args)
            ];
        _ ->
            []
    end.

used(Where, Reasons, Function, Args, Before) ->
    case called(fuin_group, Function, Args) of
        {raised, Class, Reason} ->
            kept(Where, {raised_after, Function, Class, Reason}, Before);
        {error, Reason} ->
            case lists:member(Reason, Reasons) of
                true -> [];
                false -> kept(Where, {reason_after, Function, Reason}, Before)
            end;
        _ ->
            []
    end.

other(Group) ->
    Me = fuin_group:me(Group),
    case [Leaf || {Leaf, _} <- fuin_group:members(Group), Leaf =/= Me] of
        [Leaf | _] -> Leaf;
        [] -> Me
    end.

%% What failed, written down to run again: the keys are not the same twice.
kept({Way, Id, Round} = Where, What, Args) ->
    Name = lists:flatten(io_lib:format("_build/fuzz/~s-~b-~b-~b.term", [Way, Id, seed(), Round])),
    ok = filelib:ensure_dir(Name),
    ok = file:write_file(Name, term_to_binary({What, Args})),
    [{Where, What}].

-spec called(module(), atom(), [dynamic()]) -> dynamic().
called(Module, Function, Args) ->
    Result =
        try
            apply(Module, Function, Args)
        catch
            Class:Reason -> {raised, Class, Reason}
        end,
    Outcome =
        case Result of
            {error, Why} -> Why;
            {raised, _, _} -> raised;
            _ -> taken
        end,
    Tally = tally(),
    _ = put(tally, Tally#{{Function, Outcome} => maps:get({Function, Outcome}, Tally, 0) + 1}),
    Result.

%% How often each call came to each end, for a run that asks: a way in that
%% only ever meets one refusal tests little.
tally() ->
    case get(tally) of
        undefined -> #{};
        Tally -> Tally
    end.

told(Way, Id) ->
    Tally = lists:sort(maps:to_list(tally())),
    _ = erase(tally),
    case os:getenv("FUIN_FUZZ_TALLY") of
        false ->
            ok;
        _ ->
            io:format(user, "~n~s ~b~n~s", [
                Way, Id, [io_lib:format("  ~p~n", [Each]) || Each <- Tally]
            ])
    end.

%% The reasons a call may give, read from the type.
-spec reasons() -> [atom()].
reasons() ->
    [Reasons] = [
        [Reason || {atom, _, Reason} <- Members]
     || {attribute, _, type, {reason, {type, _, union, Members}, []}} <- forms()
    ],
    Reasons.

-spec forms() -> dynamic().
forms() ->
    case code:lib_dir(fuin) of
        {error, bad_name} ->
            error(bad_name);
        Dir ->
            {ok, {fuin_group, [{abstract_code, {raw_abstract_v1, Forms}}]}} =
                beam_lib:chunks(filename:join(Dir, "ebin/fuin_group.beam"), [abstract_code]),
            Forms
    end.

%% Bytes that went wrong on the way: a few of bits turned, bytes set, cut
%% out, put in and said twice, an end cut off, and the end of something else.
-spec damaged(binary(), [binary()]) -> binary().
damaged(Bytes, Pool) ->
    damaged(Bytes, Pool, rand:uniform(3)).

-spec damaged(binary(), [binary()], non_neg_integer()) -> binary().

damaged(Bytes, _, 0) ->
    Bytes;
damaged(<<>>, Pool, Left) ->
    damaged(crypto:strong_rand_bytes(rand:uniform(8)), Pool, Left - 1);
damaged(Bytes, Pool, Left) ->
    Size = byte_size(Bytes),
    At = rand:uniform(Size) - 1,
    Length = min(rand:uniform(8), Size - At),
    <<Before:At/binary, Byte, After/binary>> = Bytes,
    <<_:At/binary, Slice:Length/binary, Rest/binary>> = Bytes,
    Changed =
        case rand:uniform(9) of
            1 ->
                <<Before/binary, (Byte bxor (1 bsl (rand:uniform(8) - 1))), After/binary>>;
            2 ->
                Set = binary:at(
                    <<0, 1, 16#3F, 16#40, 16#7F, 16#80, 16#BF, 16#C0, 16#FF>>, rand:uniform(9) - 1
                ),
                <<Before/binary, Set, After/binary>>;
            3 ->
                <<Before/binary, ((Byte + 1) band 16#FF), After/binary>>;
            4 ->
                <<Before/binary, ((Byte - 1) band 16#FF), After/binary>>;
            5 ->
                <<Before/binary, Rest/binary>>;
            6 ->
                <<Before/binary, (crypto:strong_rand_bytes(rand:uniform(8)))/binary, Byte,
                    After/binary>>;
            7 ->
                <<Before/binary, Slice/binary, Slice/binary, Rest/binary>>;
            8 ->
                Before;
            9 ->
                Other = at(rand:uniform(length(Pool)), Pool),
                Cut = rand:uniform(byte_size(Other) + 1) - 1,
                <<_:Cut/binary, End/binary>> = Other,
                <<Before/binary, End/binary>>
        end,
    damaged(Changed, Pool, Left - 1).

%% Groups made here.

member(Suite, Name) ->
    fuin_key_package:new(Suite, fuin_suite:key_pair(Suite), Name, {0, 1 bsl 40}).

%% A group of those names, each one's own view of it, the first one's first.
grown(Suite, Names) ->
    [{KeyPackage, Private} | Others] = [member(Suite, Name) || Name <- Names],
    {ok, Alone} = fuin_group:create(Suite, ~"group", KeyPackage, Private, #{}),
    {ok, #{welcome := Welcome}, Staged} = fuin_group:commit(Alone, #{
        proposals => [{add, Each} || {Each, _} <- Others]
    }),
    {ok, First} = fuin_group:merge(Staged),
    {welcome, Sealed} = wire(Welcome),
    [
        First
        | [
            begin
                {ok, Group} = fuin_group:join(Sealed, Theirs, TheirPrivate, #{}),
                Group
            end
         || {Theirs, TheirPrivate} <- Others
        ]
    ].

%% One of them commits and those who stay follow. The one who committed comes
%% first.
-spec moved([fuin_group:t()], pos_integer(), fuin_group:commit_options()) -> [fuin_group:t()].
moved(Groups, Who, Opts) ->
    Committer = at(Who, Groups),
    {ok, #{commit := Commit}, Staged} = fuin_group:commit(Committer, Opts),
    {ok, Mine} = fuin_group:merge(Staged),
    Message = wire(Commit),
    [
        Mine
        | [
            Next
         || Group <- Groups,
            Group =/= Committer,
            {ok, {commit, _}, Next} <- [fuin_group:handle(Group, Message, #{})]
        ]
    ].

%% `lists:nth/2` with the type of what is in the list.
-spec at(pos_integer(), [T]) -> T.
at(1, [First | _]) -> First;
at(Place, [_ | Rest]) -> at(Place - 1, Rest).

wire(Message) ->
    {ok, Decoded} = fuin_decode:message(fuin_encode:message(Message)),
    Decoded.

%% The group term is opaque: what a member who cheats does with its own keys
%% is reached through a function the type checker does not follow.
-spec inside(fuin_group:t()) -> dynamic().
inside(Group) ->
    binary_to_term(term_to_binary(Group)).

%% Content signed and tagged by a member, as a PublicMessage.
forged(Group, Content) ->
    #{
        suite := Suite,
        context := #{group_id := GroupId, epoch := Epoch} = Context,
        me := Me,
        signature_key := SignatureKey,
        secrets := #{membership := Key}
    } = inside(Group),
    #{auth := Auth} =
        Signed = fuin_framing:sign(
            Suite,
            SignatureKey,
            public_message,
            #{
                group_id => GroupId,
                epoch => Epoch,
                sender => {member, Me},
                authenticated_data => <<>>,
                content => Content
            },
            Context
        ),
    Tagged =
        case Content of
            {commit, _} -> Signed#{auth := Auth#{confirmation_tag := ~"not the tag"}};
            _ -> Signed
        end,
    wire({public_message, fuin_framing:public(Suite, Key, Tagged, Context)}).
