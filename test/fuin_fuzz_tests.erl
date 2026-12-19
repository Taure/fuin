-module(fuin_fuzz_tests).
-moduledoc """
Input made at random, held against one rule: what comes from outside gives
`{ok, _}` or `{error, Reason}` with a reason of `t:fuin_group:reason/0`, and
nothing raises.

Five ways in:

- `bytes`: bytes of every struct, damaged, to the decoders;
- `outside`: messages of a group, damaged, to a member, a joiner and someone
  who comes in from outside;
- `inside`: proposals and commits that a member damaged and then signed;
- `entering`: the commit of someone who comes in from outside, damaged and
  then signed again by the one who made it;
- `trees`: a GroupInfo and a Welcome from a member who changed the tree and
  made everything else fit it.

`FUIN_FUZZ_ROUNDS` is how many times each input of a way is damaged, on each
suite. `FUIN_FUZZ_SEED` picks the damage. It does not make a run come back:
the keys are new every time, and so are the signatures of three suites and
with them the lengths. So a run that fails writes what it failed on to
`_build/fuzz/`, the keys of the test groups with it.

A call that takes longer than ten seconds has failed.
""".

-include_lib("eunit/include/eunit.hrl").

%% Reached through `apply/3`, which keeps what they raise.
-export([decode/2, encode/2, welcome/5, outsider/5, run/4]).

-define(SUITES, [1, 2, 3, 4, 5, 6, 7]).
%% The longest one call may take, in milliseconds.
-define(SLOW, 10000).

%% A way that hangs ends: a round takes well under a second.
limit() -> 120 + rounds() * 4.

name(Id) -> "suite " ++ integer_to_list(Id).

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
    {timeout, limit(), fun() ->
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
        },
        {
            ~"private_content",
            {private_content, commit},
            fuin_encode:private_content(
                {commit, #{proposals => [], path => undefined}},
                Auth#{confirmation_tag := ~"tag"},
                0
            )
        }
    ].

decoded(Kind, Bytes) ->
    case called(?MODULE, decode, [Kind, Bytes]) of
        {ok, Term} ->
            case called(?MODULE, encode, [Kind, Term]) of
                Bytes -> [];
                Other -> [{rewritten, Kind, binary:encode_hex(Bytes), Other}]
            end;
        {ok, Body, Auth} ->
            %% What is left over is the padding.
            Bare = byte_size(fuin_encode:private_content(Body, Auth, 0)),
            Padding =
                case byte_size(Bytes) - Bare of
                    Left when Left > 0 -> Left;
                    _ -> 0
                end,
            case fuin_encode:private_content(Body, Auth, Padding) of
                Bytes -> [];
                Other -> [{rewritten, Kind, binary:encode_hex(Bytes), Other}]
            end;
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
        {timeout, limit(),
            {name(Id), fun() ->
                _ = rand:seed(exsss, {seed(), Id, 2}),
                {ok, Suite} = fuin_suite:find(Id),
                Reasons = reasons(),
                [A, B, _] = grown(Suite, [~"a", ~"b", ~"c"]),
                {NewKeyPackage, _} = New = member(Suite, ~"d"),
                Outsider = member(Suite, ~"e"),
                {ok, Public, A1} = fuin_group:propose(A, {remove, 2}, #{wire => public_message}),
                {ok, Private, A2} = fuin_group:propose(A1, update, #{}),
                {ok, Sealed, A3} = fuin_group:seal(A2, ~"hello", #{}),
                {ok, _, _} = fuin_group:seal(A3, ~"more", #{}),
                {ok, #{commit := Commit, welcome := {welcome, _} = Welcome}, _} = fuin_group:commit(
                    A, #{
                        proposals => [{add, NewKeyPackage}], wire => public_message
                    }
                ),
                {ok, #{commit := Hidden}, _} = fuin_group:commit(A, #{}),
                Info = fuin_group:group_info(B, #{}),
                {group_info, Signed} = wire(Info),
                {ok, Entering, _} = fuin_group:enter(
                    Signed, element(1, Outsider), element(2, Outsider), #{}
                ),
                Seeds = [
                    fuin_encode:message(Message)
                 || Message <- [
                        Public,
                        Private,
                        Sealed,
                        Commit,
                        Hidden,
                        Entering,
                        Welcome,
                        Info,
                        {key_package, NewKeyPackage}
                    ]
                ],
                %% Each of them is taken as it is, so what refuses one that
                %% was damaged is the damage.
                ?assertEqual(
                    [],
                    [
                        {Function, element(1, Result)}
                     || Seed <- Seeds,
                        {_, Module, Function, Args} <- calls(B, New, Outsider, Seed),
                        Result <- [called(Module, Function, Args)],
                        element(1, Result) =/= ok
                    ]
                ),
                Failed = [
                    Found
                 || Seed <- Seeds,
                    Round <- lists:seq(1, rounds()),
                    Found <- arrived(
                        {outside, Id, Round}, Reasons, B, New, Outsider, Seeds, damaged(Seed, Seeds)
                    )
                ],
                told(outside, Id),
                ?assertEqual([], Failed)
            end}}
     || Id <- ?SUITES
    ].

%% The end of one message put after nothing of another is that message,
%% whole: what is one of the messages again is not damaged.
arrived(Where, Reasons, Member, New, Outsider, Seeds, Bytes) ->
    Calls =
        case lists:member(Bytes, Seeds) of
            true -> [];
            false -> calls(Member, New, Outsider, Bytes)
        end,
    [
        Found
     || {Rule, Module, Function, Args} <- Calls,
        Found <- held(Where, Rule, Reasons, Module, Function, Args)
    ].

%% Who a message goes to, and the rule for it once it was damaged. A Welcome
%% holds what is for others too, so one that is taken must give a group that
%% works. Nothing else is taken.
calls(Member, {KeyPackage, Private}, {Other, OthersPrivate}, Bytes) ->
    case fuin_decode:message(Bytes) of
        {error, malformed} ->
            [];
        {ok, {welcome, Welcome}} ->
            [{works, fuin_group, join, [Welcome, KeyPackage, Private, #{}]}];
        {ok, {group_info, Info}} ->
            [{strict, fuin_group, enter, [Info, Other, OthersPrivate, #{}]}];
        {ok, {key_package, Changed}} ->
            [{strict, fuin_group, commit, [Member, #{proposals => [{add, Changed}]}]}];
        {ok, {public_message, #{content := #{sender := new_member_commit}}} = Message} ->
            [{strict, fuin_group, handle, [Member, Message, #{external => join}]}];
        {ok, Message} ->
            [
                {strict, fuin_group, handle, [Member, Message, Opts]}
             || Opts <- [#{}, #{external => join}]
            ]
    end.

%% What a member can send that this library would not make: the bytes of a
%% proposal or a commit, damaged, then signed and tagged as its own. A
%% proposal that is taken does not split the group or stop it: the next
%% commit either holds it or leaves it out, and a third member follows. A
%% commit goes with a confirmation tag that is not its own, since the one who
%% damaged it cannot make the right one: it is never taken, and all that
%% comes before the tag is checked on the way.
inside_test_() ->
    [
        {timeout, limit(),
            {name(Id), fun() ->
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
            Args = [A, Message, Known],
            case called(fuin_group, handle, Args) of
                {ok, {proposal, _, _}, A1} when Kind =:= proposal ->
                    followed(Where, A1, C, Message, Known);
                Result ->
                    judged(Where, strict, Reasons, handle, Args, Result)
            end
    end.

followed(Where, A, C, Message, Known) ->
    case called(fuin_group, handle, [C, Message, Known]) of
        {ok, {proposal, _, _}, C1} ->
            case called(fuin_group, commit, [A, Known]) of
                {ok, #{commit := Commit}, _} ->
                    case called(fuin_group, handle, [C1, wire(Commit), Known]) of
                        {ok, {commit, _}, _} -> [];
                        {ok, {removed, _}, _} -> [];
                        Other -> kept(Where, {split, Other}, [A, C1, Message])
                    end;
                Other ->
                    kept(Where, {stuck, Other}, [A, Message])
            end;
        Other ->
            kept(Where, {uneven, Other}, [A, C, Message])
    end.

%% Someone who comes in by a commit of their own signs it with a key they
%% chose, so the signature holds nothing back. Their commit, damaged, with
%% the leaf of its path and the whole signed again by the one who made it,
%% and the confirmation tag it had. Only the commit as it was is taken.
entering_test_() ->
    [
        {timeout, limit(),
            {name(Id), fun() ->
                _ = rand:seed(exsss, {seed(), Id, 5}),
                {ok, Suite} = fuin_suite:find(Id),
                Reasons = reasons(),
                [A, B, _] = grown(Suite, [~"a", ~"b", ~"c"]),
                {KeyPackage, #{signature := SignatureKey} = Private} = member(Suite, ~"d"),
                {group_info, Info} = wire(fuin_group:group_info(A, #{})),
                {ok, Whole, Entered} = fuin_group:enter(Info, KeyPackage, Private, #{}),
                ?assertMatch(
                    {ok, {entered, _, undefined}, _},
                    fuin_group:handle(B, wire(Whole), #{external => join})
                ),
                {public_message, #{
                    content := #{content := {commit, Commit}},
                    auth := #{confirmation_tag := Tag}
                }} = Whole,
                Bytes = fuin_encode:commit(Commit),
                Sign = [B, SignatureKey, fuin_group:me(Entered), Tag],
                Failed = [
                    Found
                 || Round <- lists:seq(1, rounds() * 4),
                    Found <- entered(
                        {entering, Id, Round}, Reasons, B, Sign, Commit, damaged(Bytes, [Bytes])
                    )
                ],
                told(entering, Id),
                ?assertEqual([], Failed)
            end}}
     || Id <- ?SUITES
    ].

entered(Where, Reasons, Member, Sign, Whole, Bytes) ->
    case decode(commit, Bytes) of
        {error, malformed} ->
            [];
        {ok, Commit} ->
            case called(?MODULE, outsider, Sign ++ [Commit]) of
                %% Two suites sign the same thing the same way.
                {Whole, _} ->
                    [];
                {_, Message} ->
                    [
                        Found
                     || Opts <- [#{external => join}, #{external => {replace, 1}}, #{}],
                        Found <- held(
                            Where, strict, Reasons, fuin_group, handle, [Member, Message, Opts]
                        )
                    ] ++ asked(Where, Message);
                _ ->
                    []
            end
    end.

%% Who comes in, asked of a commit before it is handled.
asked(Where, Message) ->
    case called(fuin_group, entering, [Message]) of
        {ok, #{}, _} -> [];
        {error, Reason} when Reason =:= sender; Reason =:= path; Reason =:= proposals -> [];
        Other -> kept(Where, {entering, Other}, [Message])
    end.

-spec outsider(fuin_group:t(), binary(), non_neg_integer(), binary(), dynamic()) -> dynamic().
outsider(Member, SignatureKey, Seat, Tag, Commit) ->
    #{suite := Suite, context := #{group_id := GroupId, epoch := Epoch} = Context} = inside(Member),
    Resigned =
        case Commit of
            #{path := #{leaf_node := Leaf} = Path} ->
                Commit#{
                    path := Path#{
                        leaf_node := fuin_leaf_node:sign(Suite, SignatureKey, Leaf, {GroupId, Seat})
                    }
                };
            _ ->
                Commit
        end,
    #{auth := Auth} =
        Signed = fuin_framing:sign(
            Suite,
            SignatureKey,
            public_message,
            #{
                group_id => GroupId,
                epoch => Epoch,
                sender => new_member_commit,
                authenticated_data => <<>>,
                content => {commit, Resigned}
            },
            Context
        ),
    Tagged = Signed#{auth := Auth#{confirmation_tag := Tag}},
    {Resigned, wire({public_message, fuin_framing:public(Suite, <<>>, Tagged, Context)})}.

%% A member who changes the tree and makes the rest fit: the tree hash, the
%% confirmation tag, the signature of the GroupInfo and the Welcome. A group
%% that comes out of it works.
trees_test_() ->
    [
        {timeout, limit(),
            {name(Id), fun() ->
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
                        welcome(Suite, B, New, Nodes, undefined),
                        NewKeyPackage,
                        element(2, New),
                        #{}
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
    %% Half the time with a path secret, which is not one of the tree.
    PathSecret =
        case Where of
            {_, _, Round} when Round rem 2 =:= 1 -> rand:bytes(fuin_suite:nh(Suite));
            _ -> undefined
        end,
    case called(?MODULE, welcome, [Suite, Group, New, Nodes, PathSecret]) of
        {raised, _, _} ->
            [];
        Welcome ->
            Info = info(Suite, Group, Nodes, crypto:strong_rand_bytes(fuin_suite:nh(Suite))),
            held(Where, works, Reasons, fuin_group, join, [Welcome, KeyPackage, Private, #{}]) ++
                held(Where, works, Reasons, fuin_group, enter, [Info, Other, OthersPrivate, #{}])
    end.

-spec welcome(fuin_suite:t(), fuin_group:t(), dynamic(), dynamic(), binary() | undefined) ->
    dynamic().
welcome(Suite, Group, {KeyPackage, _}, Nodes, PathSecret) ->
    Joiner = crypto:strong_rand_bytes(fuin_suite:nh(Suite)),
    fuin_welcome:seal(
        Suite,
        info(Suite, Group, Nodes, Joiner),
        Joiner,
        fuin_key_schedule:psk_secret(Suite, []),
        [],
        [{KeyPackage, PathSecret}]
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

%% One call held against the rule. `strict`: nothing is taken, but the word
%% that the one who handles it was removed, which it has no key to check.
%% `works`: a group that comes back can be used.
held(Where, Rule, Reasons, Module, Function, Args) ->
    judged(Where, Rule, Reasons, Function, Args, called(Module, Function, Args)).

judged(Where, Rule, Reasons, Function, Args, Result) ->
    case Result of
        {error, Reason} ->
            case lists:member(Reason, Reasons) of
                true -> [];
                false -> kept(Where, {reason, Function, Reason}, Args)
            end;
        {raised, Class, Reason} ->
            kept(Where, {raised, Function, Class, Reason}, Args);
        {ok, {removed, _}, _} when Rule =:= strict ->
            [];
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
            ]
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
    case [Index || {Index, _} <- fuin_group:members(Group), Index =/= Me] of
        [Index | _] -> Index;
        [] -> Me
    end.

%% What failed, written down to run again: the keys are not the same twice.
%% The groups go in whole, private keys and all. They are groups of this
%% test, and nothing outside a test may do the same.
kept({Way, Id, Round} = Where, What, Args) ->
    Name = lists:flatten(
        io_lib:format("_build/fuzz/~s-~b-~b-~b-~b.term", [
            Way, Id, seed(), Round, erlang:unique_integer([positive, monotonic])
        ])
    ),
    ok = filelib:ensure_dir(Name),
    ok = file:write_file(Name, term_to_binary({What, Args})),
    [{Where, What}].

-spec called(module(), atom(), [dynamic()]) -> dynamic().
called(Module, Function, Args) ->
    {Pid, Monitor} = spawn_monitor(?MODULE, run, [self(), Module, Function, Args]),
    Result =
        receive
            {Pid, Returned} ->
                true = erlang:demonitor(Monitor, [flush]),
                Returned;
            {'DOWN', Monitor, process, Pid, Down} ->
                {raised, exit, Down}
        after ?SLOW ->
            true = erlang:demonitor(Monitor, [flush]),
            true = exit(Pid, kill),
            {raised, exit, slow}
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

%% A call in a process of its own, so that one that does not end can be
%% ended.
-spec run(pid(), module(), atom(), [dynamic()]) -> dynamic().
run(Parent, Module, Function, Args) ->
    Parent !
        {
            self(),
            try
                apply(Module, Function, Args)
            catch
                Class:Reason -> {raised, Class, Reason}
            end
        }.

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
    damaged(rand:bytes(rand:uniform(8)), Pool, Left - 1);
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
                <<Before/binary, (rand:bytes(rand:uniform(8)))/binary, Byte, After/binary>>;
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
%% is reached through a function neither type checker follows. A test may;
%% nothing else reads a group this way.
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
