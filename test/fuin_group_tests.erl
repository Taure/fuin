-module(fuin_group_tests).

-include_lib("eunit/include/eunit.hrl").

%% The passive client vectors: join from a Welcome, then follow the group
%% through every epoch and end each one with its epoch authenticator.
welcome_test_() ->
    Vectors = fuin_vectors:load("passive-client-welcome"),
    [?_assertEqual(56, length(Vectors)) | [?_test(passive(V)) || V <- Vectors]].

commit_test_() ->
    Vectors = fuin_vectors:load("passive-client-handling-commit"),
    [?_assertEqual(91, length(Vectors)) | [?_test(passive(V)) || V <- Vectors]].

random_test_() ->
    Vectors = fuin_vectors:load("passive-client-random"),
    [?_assertEqual(1, length(Vectors)) | [{timeout, 300, ?_test(passive(V))} || V <- Vectors]].

passive(V) ->
    Suite = fuin_vectors:suite(V),
    {ok, {key_package, KeyPackage}} = fuin_decode:message(fuin_vectors:hex(V, ~"key_package")),
    {ok, {welcome, Welcome}} = fuin_decode:message(fuin_vectors:hex(V, ~"welcome")),
    Private = #{
        init => scalar(Suite, fuin_vectors:hex(V, ~"init_priv")),
        encryption => scalar(Suite, fuin_vectors:hex(V, ~"encryption_priv")),
        signature => scalar(Suite, fuin_vectors:hex(V, ~"signature_priv"))
    },
    #{init_key := InitKey, leaf_node := #{encryption_key := LeafKey}} = KeyPackage,
    ?assertEqual(InitKey, fuin_hpke:public(Suite, maps:get(init, Private))),
    ?assertEqual(LeafKey, fuin_hpke:public(Suite, maps:get(encryption, Private))),
    Psks =
        #{
            fuin_vectors:hex(Psk, ~"psk_id") => fuin_vectors:hex(Psk, ~"psk")
         || Psk <- fuin_vectors:list(V, ~"external_psks")
        },
    {ok, Group} = fuin_group:join(Welcome, KeyPackage, Private, with_tree(V, #{psks => Psks})),
    ?assertEqual(
        fuin_vectors:hex(V, ~"initial_epoch_authenticator"), fuin_group:authenticator(Group)
    ),
    followed(Group, fuin_vectors:list(V, ~"epochs"), #{psks => Psks}).

%% The generator of the vectors writes a P-521 private key without its leading
%% zero bytes: 65 bytes for most. RFC 9180 section 7.1 has it at 66, and so
%% does this library. A private key never travels, so the vectors show nothing
%% about the protocol here.
scalar(#{id := 5}, Key) when byte_size(Key) < 66 ->
    <<0:((66 - byte_size(Key)) * 8), Key/binary>>;
scalar(_, Key) ->
    Key.

-spec with_tree(json:decode_value(), fuin_group:join_options()) -> fuin_group:join_options().
with_tree(#{~"ratchet_tree" := Hex}, Opts) when is_binary(Hex) ->
    {ok, Nodes} = fuin_decode:ratchet_tree(binary:decode_hex(Hex)),
    Opts#{tree => Nodes};
with_tree(#{~"ratchet_tree" := null}, Opts) ->
    Opts.

followed(_, [], _) ->
    ok;
followed(Group, [Epoch | Rest], Opts) ->
    Proposed = proposed(Group, fuin_vectors:list(Epoch, ~"proposals"), Opts),
    {ok, Commit} = fuin_decode:message(fuin_vectors:hex(Epoch, ~"commit")),
    {ok, {commit, _}, Next} = fuin_group:handle(Proposed, Commit, Opts),
    ?assertEqual(fuin_group:epoch(Group) + 1, fuin_group:epoch(Next)),
    ?assertEqual(fuin_vectors:hex(Epoch, ~"epoch_authenticator"), fuin_group:authenticator(Next)),
    followed(Next, Rest, Opts).

proposed(Group, [], _) ->
    Group;
proposed(Group, [Hex | Rest], Opts) when is_binary(Hex) ->
    {ok, Message} = fuin_decode:message(binary:decode_hex(Hex)),
    {ok, {proposal, _, _}, Group1} = fuin_group:handle(Group, Message, Opts),
    proposed(Group1, Rest, Opts).

%% Groups made here. `Groups` maps a name to that member's view of the group.

member(Suite, Name) ->
    fuin_key_package:new(Suite, fuin_suite:key_pair(Suite), Name, {0, 1 bsl 40}).

created(Id, Opts) ->
    {ok, Suite} = fuin_suite:find(Id),
    {KeyPackage, Private} = member(Suite, ~"a"),
    {ok, Group} = fuin_group:create(Suite, ~"group", KeyPackage, Private, Opts),
    {Suite, #{~"a" => Group}}.

%% The options of a commit, cut down to what the other calls take.
-spec handling(fuin_group:commit_options()) -> fuin_group:handle_options().
handling(Opts) ->
    Held =
        case Opts of
            #{psks := Psks} -> #{psks => Psks};
            #{} -> #{}
        end,
    case Opts of
        #{now := Now} -> Held#{now => Now};
        #{} -> Held
    end.

-spec joining(fuin_group:commit_options()) -> fuin_group:join_options().
joining(#{psks := Psks}) -> #{psks => Psks};
joining(#{}) -> #{}.

-spec proposing(fuin_group:commit_options()) -> fuin_group:propose_options().
proposing(#{wire := Wire}) -> #{wire => Wire};
proposing(#{}) -> #{}.

%% What goes out comes back in from the wire.
wire(Message) ->
    {ok, Decoded} = fuin_decode:message(fuin_encode:message(Message)),
    Decoded.

%% `Who` commits, everyone else takes the commit.
committed(Groups, Who, Opts) ->
    {ok, #{commit := Commit, welcome := Welcome}, Staged} =
        fuin_group:commit(maps:get(Who, Groups), Opts),
    {ok, Mine} = fuin_group:merge(Staged),
    Others =
        #{
            Name => begin
                {ok, {commit, _}, Next} = fuin_group:handle(Group, wire(Commit), handling(Opts)),
                Next
            end
         || Name := Group <- Groups, Name =/= Who
        },
    agreed(Others#{Who => Mine}),
    {Others#{Who => Mine}, Welcome}.

%% `Who` adds new members, who join from the Welcome.
joined(Suite, Groups, Who, Names, Opts) ->
    welcomed(Groups, Who, [{Name, member(Suite, Name)} || Name <- Names], Opts).

%% The same, for members who bring their key packages.
welcomed(Groups, Who, Brought, Opts) ->
    New = maps:from_list(Brought),
    Adds = [{add, KeyPackage} || {_, {KeyPackage, _}} <- Brought],
    {Groups1, Welcome} = committed(Groups, Who, Opts#{proposals => Adds}),
    {welcome, Sealed} = wire(Welcome),
    Groups2 = maps:merge(
        Groups1,
        #{
            Name => begin
                {ok, Group} = fuin_group:join(Sealed, KeyPackage, Private, joining(Opts)),
                Group
            end
         || Name := {KeyPackage, Private} <- New
        }
    ),
    agreed(Groups2),
    Groups2.

agreed(Groups) ->
    [First | Rest] = maps:values(Groups),
    [keyed(Group) || Group <- [First | Rest]],
    [
        begin
            ?assertEqual(fuin_group:epoch(First), fuin_group:epoch(Group)),
            ?assertEqual(fuin_group:authenticator(First), fuin_group:authenticator(Group)),
            ?assertEqual(fuin_group:tree(First), fuin_group:tree(Group)),
            ?assertEqual(
                fuin_group:export(First, ~"label", ~"context", 32),
                fuin_group:export(Group, ~"label", ~"context", 32)
            )
        end
     || Group <- Rest
    ],
    ok.

%% `Who` says something and everyone else reads it.
said(Groups, Who, Data) ->
    {ok, Message, Mine} = fuin_group:seal(maps:get(Who, Groups), Data, #{}),
    Leaf = fuin_group:me(Mine),
    Others =
        #{
            Name => begin
                {ok, {application, Leaf, Data}, Next} = fuin_group:handle(
                    Group, wire(Message), #{}
                ),
                Next
            end
         || Name := Group <- Groups, Name =/= Who
        },
    Others#{Who => Mine}.

chatted(Groups) ->
    chatted(Groups, maps:keys(Groups)).

chatted(Groups, []) -> Groups;
chatted(Groups, [Who | Rest]) -> chatted(said(Groups, Who, <<"from ", Who/binary>>), Rest).

%% `Who` proposes and everyone else keeps the proposal.
proposed_by(Groups, Who, Proposal, Opts) ->
    {ok, Message, Mine} = fuin_group:propose(maps:get(Who, Groups), Proposal, proposing(Opts)),
    Others =
        #{
            Name => begin
                {ok, {proposal, _, _}, Next} = fuin_group:handle(
                    Group, wire(Message), handling(Opts)
                ),
                Next
            end
         || Name := Group <- Groups, Name =/= Who
        },
    Others#{Who => Mine}.

%% A group is created, grows, talks, has a member change its key, loses a
%% member and goes on, for every suite and both ways to send a handshake
%% message.
life_test_() ->
    [
        {timeout, 120, {lists:flatten(io_lib:format("~p ~p", [Id, Wire])), ?_test(life(Id, Wire))}}
     || Id <- lists:seq(1, 7), Wire <- [public_message, private_message]
    ].

life(Id, Wire) ->
    Opts = #{wire => Wire},
    {Suite, Alone} = created(Id, #{}),
    ?assertEqual(0, fuin_group:epoch(maps:get(~"a", Alone))),
    ?assertEqual(~"group", fuin_group:id(maps:get(~"a", Alone))),
    Two = chatted(joined(Suite, Alone, ~"a", [~"b"], Opts)),
    Four = chatted(joined(Suite, Two, ~"b", [~"c", ~"d"], Opts)),
    ?assertEqual(2, fuin_group:epoch(maps:get(~"d", Four))),
    ?assertEqual(
        [{0, ~"a"}, {1, ~"b"}, {2, ~"c"}, {3, ~"d"}],
        [
            {Leaf, Name}
         || {Leaf, #{credential := {basic, Name}}} <- fuin_group:members(maps:get(~"c", Four))
        ]
    ),
    Updated = proposed_by(Four, ~"c", update, Opts),
    {Moved, undefined} = committed(Updated, ~"a", Opts),
    {Empty, undefined} = committed(chatted(Moved), ~"d", Opts),
    Leaving = maps:get(~"c", Empty),
    {ok, #{commit := Commit}, Staged} = fuin_group:commit(
        maps:get(~"b", Empty), Opts#{proposals => [{remove, 2}]}
    ),
    {ok, B} = fuin_group:merge(Staged),
    {ok, {removed, 1}, Out} = fuin_group:handle(Leaving, wire(Commit), #{}),
    ?assertEqual(fuin_group:epoch(Leaving), fuin_group:epoch(Out)),
    Left =
        #{
            Name => begin
                {ok, {commit, 1}, Next} = fuin_group:handle(
                    maps:get(Name, Empty), wire(Commit), #{}
                ),
                Next
            end
         || Name <- [~"a", ~"d"]
        },
    Three = chatted(Left#{~"b" => B}),
    agreed(Three),
    ?assertEqual([0, 1, 3], [Leaf || {Leaf, _} <- fuin_group:members(B)]),
    {ok, Late, _} = fuin_group:seal(B, ~"after", #{}),
    ?assertEqual({error, epoch}, fuin_group:handle(Out, wire(Late), #{})),
    Back = chatted(joined(Suite, Three, ~"d", [~"e"], Opts)),
    ?assertEqual(2, fuin_group:me(maps:get(~"e", Back))),
    ?assertNotEqual(
        fuin_group:authenticator(maps:get(~"a", Three)),
        fuin_group:authenticator(maps:get(~"a", Back))
    ).

%% A larger group, every member committing in turn.
turns_test_() ->
    {timeout, 120,
        ?_test(begin
            {Suite, Alone} = created(1, #{}),
            Names = [<<"m", (integer_to_binary(N))/binary>> || N <- lists:seq(1, 8)],
            Groups = joined(Suite, Alone, ~"a", Names, #{}),
            Final = turned(Groups, maps:keys(Groups)),
            ?assertEqual(10, fuin_group:epoch(maps:get(~"a", Final))),
            chatted(Final)
        end)}.

turned(Groups, []) ->
    Groups;
turned(Groups, [Who | Rest]) ->
    {Next, undefined} = committed(Groups, Who, #{}),
    turned(Next, Rest).

%% A commit that only adds may leave the update path out. The new member then
%% gets no path secret and holds only its own leaf key.
pathless_test() ->
    {Suite, Alone} = created(1, #{}),
    Two = joined(Suite, Alone, ~"a", [~"b"], #{}),
    Three = chatted(joined(Suite, Two, ~"a", [~"c"], #{path => false})),
    {Four, undefined} = committed(Three, ~"c", #{}),
    chatted(Four),
    {ok, #{commit := {public_message, #{content := #{content := {commit, Commit}}}}}, _} =
        fuin_group:commit(maps:get(~"a", Four), #{
            wire => public_message, path => false, proposals => [{remove, 1}]
        }),
    ?assertMatch(#{path := #{nodes := [_ | _]}}, Commit),
    {ok, #{commit := {public_message, #{content := #{content := {commit, Bare}}}}}, _} =
        fuin_group:commit(maps:get(~"a", Four), #{wire => public_message, path => false}),
    ?assertMatch(#{proposals := [], path := #{}}, Bare).

%% The tree may travel outside the Welcome.
tree_test() ->
    {Suite, Alone} = created(1, #{}),
    {KeyPackage, Private} = member(Suite, ~"b"),
    {ok, #{welcome := {welcome, Welcome}}, Staged} = fuin_group:commit(maps:get(~"a", Alone), #{
        proposals => [{add, KeyPackage}], ratchet_tree => false
    }),
    {ok, A} = fuin_group:merge(Staged),
    ?assertEqual({error, no_tree}, fuin_group:join(Welcome, KeyPackage, Private, #{})),
    {ok, B} = fuin_group:join(Welcome, KeyPackage, Private, #{tree => fuin_group:tree(A)}),
    chatted(#{~"a" => A, ~"b" => B}),
    [First, {parent, _}, Last] = fuin_group:tree(A),
    ?assertEqual(
        {error, tree_hash},
        fuin_group:join(Welcome, KeyPackage, Private, #{tree => [First, undefined, Last]})
    ),
    ?assertEqual(
        {error, too_large},
        fuin_group:join(Welcome, KeyPackage, Private, #{tree => fuin_group:tree(A), max_leaves => 1})
    ),
    {Other, Unrelated} = member(Suite, ~"b"),
    ?assertEqual({error, not_for_me}, fuin_group:join(Welcome, Other, Unrelated, #{})),
    ?assertEqual({error, not_for_me}, fuin_group:join(Welcome, KeyPackage, Unrelated, #{})),
    #{encrypted_group_info := <<Byte, Info/binary>>} = Welcome,
    ?assertEqual(
        {error, decrypt},
        fuin_group:join(
            Welcome#{encrypted_group_info := <<(Byte bxor 1), Info/binary>>},
            KeyPackage,
            Private,
            #{tree => fuin_group:tree(A)}
        )
    ).

%% PSKs: one from outside, and the resumption secret of an earlier epoch.
psk_test() ->
    Known = #{psks => #{~"id" => ~"a pre-shared key"}},
    {Suite, Alone} = created(1, #{}),
    Two = joined(Suite, Alone, ~"a", [~"b"], #{}),
    Proposed = proposed_by(Two, ~"b", {psk, ~"id"}, Known),
    {ok, #{commit := Commit}, _} = fuin_group:commit(maps:get(~"a", Proposed), Known),
    ?assertMatch(
        {ok, #{dropped := [_]}, _}, fuin_group:commit(maps:get(~"a", Proposed), #{})
    ),
    ?assertEqual({error, psk}, fuin_group:handle(maps:get(~"b", Proposed), wire(Commit), #{})),
    ?assertEqual(
        {error, confirmation_tag},
        fuin_group:handle(maps:get(~"b", Proposed), wire(Commit), #{psks => #{~"id" => ~"other"}})
    ),
    {Keyed, undefined} = committed(Proposed, ~"a", Known),
    {Resumed, undefined} = committed(chatted(Keyed), ~"b", #{proposals => [{resumption, 1}]}),
    Three = joined(Suite, Resumed, ~"a", [~"c"], Known#{proposals => [{psk, ~"id"}]}),
    chatted(Three),
    ?assertEqual(
        {error, psk},
        fuin_group:commit(maps:get(~"a", Three), #{proposals => [{resumption, 99}]})
    ),
    ?assertEqual(
        {error, psk},
        fuin_group:commit(maps:get(~"a", Three), #{proposals => [{resumption, 3}]})
    ),
    ?assertEqual(
        {error, psk}, fuin_group:propose(maps:get(~"b", Three), {resumption, 3}, #{})
    ),
    ?assertMatch(
        {ok, _, _},
        fuin_group:commit(maps:get(~"a", Three), Known#{
            proposals => [{resumption, 4}, {resumption, 4}, {psk, ~"id"}, {psk, ~"id"}]
        })
    ),
    {KeyPackage, Private} = member(Suite, ~"d"),
    {ok, #{welcome := {welcome, Welcome}}, _} = fuin_group:commit(maps:get(~"a", Three), Known#{
        proposals => [{add, KeyPackage}, {psk, ~"id"}]
    }),
    ?assertEqual({error, psk}, fuin_group:join(Welcome, KeyPackage, Private, #{})),
    ?assertMatch({ok, _}, fuin_group:join(Welcome, KeyPackage, Private, Known)),
    ?assertEqual(
        {error, psk},
        fuin_group:commit(maps:get(~"a", Three), #{
            proposals => [{add, KeyPackage}, {resumption, 4}]
        })
    ).

%% Only as many epochs back as the group keeps.
%% Every private key a member holds is the key of the node it is held for.
keyed(Group) ->
    #{suite := Suite, tree := Tree, keys := Keys} = groups_inside(Group),
    [
        ?assertEqual({ok, fuin_hpke:public(Suite, Private)}, fuin_tree:key(Tree, Index))
     || Index := Private <- Keys
    ].

kept_epochs_test() ->
    {_, Alone} = created(1, #{kept_epochs => 2}),
    {One, undefined} = committed(Alone, ~"a", #{}),
    {Two, undefined} = committed(One, ~"a", #{}),
    A = maps:get(~"a", Two),
    ?assertMatch({ok, _, _}, fuin_group:commit(A, #{proposals => [{resumption, 2}]})),
    ?assertMatch({ok, _, _}, fuin_group:commit(A, #{proposals => [{resumption, 1}]})),
    ?assertEqual({error, psk}, fuin_group:commit(A, #{proposals => [{resumption, 0}]})).

%% New extensions for the group context bind every member.
extensions_test() ->
    Required = fun(Extensions, Proposals, Credentials) ->
        {3,
            fuin_encode:required_capabilities(#{
                extensions => Extensions, proposals => Proposals, credentials => Credentials
            })}
    end,
    {Suite, Alone} = created(1, #{}),
    Two = joined(Suite, Alone, ~"a", [~"b"], #{}),
    {Set, undefined} = committed(Two, ~"a", #{
        proposals => [{extensions, [Required([3], [1], [1]), {5, <<0>>}]}]
    }),
    Three = chatted(joined(Suite, Set, ~"b", [~"c"], #{})),
    A = maps:get(~"a", Three),
    [
        ?assertEqual(
            {error, Reason}, fuin_group:commit(A, #{proposals => [{extensions, Extensions}]})
        )
     || {Reason, Extensions} <- [
            {extensions, [{16#F000, <<>>}]},
            {extensions, [{1, ~"an application id"}]},
            {extensions, [{2, <<>>}]},
            {extensions, [{4, ~"an external key"}]},
            {extensions, [{0, <<>>}]},
            {extensions, [{6, <<>>}]},
            {extensions, [{3, ~"not required capabilities"}]},
            {capabilities, [Required([16#F000], [], [])]},
            {capabilities, [Required([], [16#F000], [])]},
            {capabilities, [Required([], [], [2])]}
        ]
    ],
    ?assertEqual(
        {error, proposals},
        fuin_group:commit(A, #{proposals => [{extensions, []}, {extensions, [{5, <<0>>}]}]})
    ),
    {Cleared, undefined} = committed(Three, ~"c", #{proposals => [{extensions, []}]}),
    chatted(Cleared),
    {KeyPackage, Private} = member(Suite, ~"z"),
    ?assertEqual(
        {error, extensions},
        fuin_group:create(Suite, ~"g", KeyPackage, Private, #{extensions => [{16#F000, <<>>}]})
    ),
    ?assertEqual(
        {error, capabilities},
        fuin_group:create(Suite, ~"g", KeyPackage, Private, #{
            extensions => [Required([], [], [2])]
        })
    ),
    ?assertMatch(
        {ok, _},
        fuin_group:create(Suite, ~"g", KeyPackage, Private, #{
            extensions => [Required([1, 2, 3, 4, 5], [1, 2, 3, 4, 5, 6, 7], [1])]
        })
    ).

%% A commit made here waits until it is merged, and another commit that
%% arrives first wins.
staged_test() ->
    Public = #{wire => public_message},
    {Suite, Alone} = created(1, #{}),
    Two = #{~"a" := A, ~"b" := B} = joined(Suite, Alone, ~"a", [~"b"], #{}),
    ?assertEqual({error, nothing}, fuin_group:merge(A)),
    {ok, #{commit := Mine}, Staged} = fuin_group:commit(A, Public),
    ?assertEqual(fuin_group:epoch(A), fuin_group:epoch(Staged)),
    {ok, {commit, 0}, Echoed} = fuin_group:handle(Staged, wire(Mine), #{}),
    {ok, Merged} = fuin_group:merge(Staged),
    ?assertEqual(fuin_group:authenticator(Merged), fuin_group:authenticator(Echoed)),
    ?assertEqual({error, own}, fuin_group:handle(A, wire(Mine), #{})),
    ?assertEqual({error, staged}, fuin_group:commit(Staged, Public)),
    {ok, #{commit := Again}, Twice} = fuin_group:commit(fuin_group:discard(Staged), Public),
    ?assertEqual({error, nothing}, fuin_group:merge(fuin_group:discard(Staged))),
    ?assertEqual({error, own}, fuin_group:handle(Twice, wire(Mine), #{})),
    ?assertMatch({ok, {commit, 0}, _}, fuin_group:handle(Twice, wire(Again), #{})),
    {ok, #{commit := Theirs}, TheirStaged} = fuin_group:commit(B, Public),
    {ok, {commit, 1}, Moved} = fuin_group:handle(Staged, wire(Theirs), #{}),
    {ok, Winner} = fuin_group:merge(TheirStaged),
    agreed(#{~"a" => Moved, ~"b" => Winner}),
    ?assertEqual({error, nothing}, fuin_group:merge(Moved)),
    ?assertEqual({error, epoch}, fuin_group:handle(Moved, wire(Mine), #{})),
    {ok, #{commit := Sealed}, Private} = fuin_group:commit(A, #{}),
    ?assertEqual({error, own}, fuin_group:handle(Private, wire(Sealed), #{})),
    {ok, Said, Mid} = fuin_group:seal(Private, ~"while waiting", #{}),
    ?assertMatch(
        {ok, {application, 0, ~"while waiting"}, _}, fuin_group:handle(B, wire(Said), #{})
    ),
    ?assertMatch({ok, _}, fuin_group:merge(Mid)),
    chatted(Two).

%% What a member may not do, and what a message that was changed on the way
%% comes to.
refused_test_() ->
    Public = #{wire => public_message},
    {Suite, Alone} = created(1, #{}),
    Three =
        #{~"a" := A, ~"b" := B, ~"c" := C} = joined(Suite, Alone, ~"a", [~"b", ~"c"], #{}),
    {ok, Said, _} = fuin_group:seal(A, ~"once", #{}),
    {ok, {application, 0, ~"once"}, Heard} = fuin_group:handle(B, wire(Said), #{}),
    {ok, Update, Updating} = fuin_group:propose(B, update, Public),
    {ok, {proposal, 1, Ref}, Waiting} = fuin_group:handle(A, wire(Update), #{}),
    {ok, #{commit := {public_message, Commit} = Whole}, _} = fuin_group:commit(Waiting, Public),
    #{content := #{content := {commit, #{proposals := Named} = Body}} = Content} = Commit,
    Altered = fun(Change) -> {public_message, maps:merge(Commit, Change)} end,
    {KeyPackage, _} = member(Suite, ~"d"),
    {Short, _} = fuin_key_package:new(Suite, fuin_suite:key_pair(Suite), ~"e", {10, 20}),
    #{leaf_node := Leaf} = KeyPackage,
    [
        ?_assertEqual([{reference, Ref}], Named),
        ?_assertEqual({error, used}, fuin_group:handle(Heard, wire(Said), #{})),
        ?_assertEqual({error, own}, fuin_group:handle(A, wire(Said), #{})),
        ?_assertMatch({ok, {proposal, 1, Ref}, _}, fuin_group:handle(Waiting, wire(Update), #{})),
        ?_assertMatch({ok, {proposal, 1, Ref}, _}, fuin_group:handle(Updating, wire(Update), #{})),
        ?_assertEqual({error, unknown_proposal}, fuin_group:handle(C, wire(Whole), #{})),
        ?_assertMatch({ok, {commit, 0}, _}, fuin_group:handle(Updating, wire(Whole), #{})),
        ?_assertEqual(
            {error, membership_tag},
            fuin_group:handle(
                Updating,
                Altered(#{content => Content#{content := {commit, Body#{proposals := []}}}}),
                #{}
            )
        ),
        ?_assertEqual(
            {error, membership_tag},
            fuin_group:handle(Updating, Altered(#{membership_tag => ~"tag"}), #{})
        ),
        ?_assertEqual(
            {error, sender},
            fuin_group:handle(Updating, Altered(#{content => Content#{sender := {member, 9}}}), #{})
        ),
        ?_assertEqual(
            {error, sender},
            fuin_group:handle(
                Updating, Altered(#{content => Content#{sender := {external, 0}}}), #{}
            )
        ),
        ?_assertEqual(
            {error, epoch},
            fuin_group:handle(Updating, Altered(#{content => Content#{epoch := 7}}), #{})
        ),
        ?_assertEqual(
            {error, epoch},
            fuin_group:handle(Updating, Altered(#{content => Content#{group_id := ~"other"}}), #{})
        ),
        ?_assertEqual({error, message}, fuin_group:handle(A, {key_package, KeyPackage}, #{})),
        ?_assertEqual(
            {error, proposals}, fuin_group:commit(A, #{proposals => [{remove, 0}]})
        ),
        ?_assertEqual(
            {error, proposals}, fuin_group:commit(A, #{proposals => [{remove, 1}, {remove, 1}]})
        ),
        ?_assertEqual({error, proposals}, fuin_group:commit(A, #{proposals => [{remove, 7}]})),
        ?_assertMatch(
            {ok, #{dropped := [Ref]}, _},
            fuin_group:commit(Waiting, #{proposals => [{remove, 1}]})
        ),
        ?_assertEqual(
            {error, duplicate_key},
            fuin_group:commit(A, #{proposals => [{add, KeyPackage}, {add, KeyPackage}]})
        ),
        ?_assertEqual(
            {error, signature},
            fuin_group:commit(A, #{
                proposals => [{add, KeyPackage#{leaf_node := Leaf#{credential := {basic, ~"x"}}}}]
            })
        ),
        ?_assertEqual(
            {error, signature},
            fuin_group:commit(A, #{proposals => [{add, KeyPackage#{extensions := [{9, <<>>}]}}]})
        ),
        ?_assertEqual(
            {error, cipher_suite},
            fuin_group:commit(A, #{proposals => [{add, KeyPackage#{cipher_suite := 2}}]})
        ),
        ?_assertEqual(
            {error, version},
            fuin_group:commit(A, #{proposals => [{add, KeyPackage#{version := 2}}]})
        ),
        ?_assertEqual(
            {error, invalid_key},
            fuin_group:commit(A, #{
                proposals => [{add, KeyPackage#{init_key := maps:get(encryption_key, Leaf)}}]
            })
        ),
        ?_assertEqual(
            {error, lifetime},
            fuin_group:commit(A, #{now => 30, proposals => [{add, Short}]})
        ),
        ?_assertEqual(
            {error, lifetime}, fuin_group:commit(A, #{now => 5, proposals => [{add, Short}]})
        ),
        ?_assertMatch(
            {ok, _, _}, fuin_group:commit(A, #{now => 15, proposals => [{add, Short}]})
        ),
        ?_assertMatch({ok, _, _}, fuin_group:commit(A, #{proposals => [{add, Short}]})),
        ?_assertEqual(
            {error, too_large},
            fuin_group:commit(maps:get(~"a", limited(#{max_leaves => 2})), #{
                proposals => [{add, KeyPackage}]
            })
        ),
        ?_assertEqual(ok, agreed(Three))
    ].

%% A group of two where both hold to the same limits.
limited(Limits) ->
    {Suite, #{~"a" := A}} = created(1, Limits),
    {KeyPackage, Private} = member(Suite, ~"b"),
    {ok, #{welcome := {welcome, Welcome}}, Staged} = fuin_group:commit(A, #{
        proposals => [{add, KeyPackage}]
    }),
    {ok, Merged} = fuin_group:merge(Staged),
    {ok, B} = fuin_group:join(Welcome, KeyPackage, Private, Limits),
    #{~"a" => Merged, ~"b" => B}.

%% An epoch holds only so many proposals.
too_many_test() ->
    #{~"a" := A, ~"b" := B} = limited(#{max_proposals => 2}),
    Public = #{wire => public_message},
    {ok, First, A1} = fuin_group:propose(A, {psk, ~"one"}, Public),
    {ok, Second, A2} = fuin_group:propose(A1, {psk, ~"two"}, Public),
    ?assertEqual({error, too_many}, fuin_group:propose(A2, {psk, ~"three"}, Public)),
    {ok, _, B1} = fuin_group:handle(B, wire(First), #{}),
    {ok, _, B2} = fuin_group:handle(B1, wire(Second), #{}),
    {ok, Third, _} = fuin_group:propose(A1, {psk, ~"three"}, Public),
    ?assertEqual({error, too_many}, fuin_group:handle(B2, wire(Third), #{})),
    Psk = fun(Id) -> {proposal, {psk, {external, Id, crypto:strong_rand_bytes(32)}}} end,
    Commit = fun(Proposals) ->
        forged(B, {commit, #{proposals => Proposals, path => undefined}})
    end,
    Known = #{psks => #{~"one" => ~"1", ~"two" => ~"2", ~"three" => ~"3"}},
    ?assertEqual(
        {error, too_many},
        fuin_group:handle(A2, Commit([Psk(~"one"), Psk(~"two"), Psk(~"three")]), Known)
    ),
    ?assertEqual(
        {error, confirmation_tag},
        fuin_group:handle(A2, Commit([Psk(~"one"), Psk(~"two")]), Known)
    ),
    {ok, {proposal, 0, Ref}, _} = fuin_group:handle(B, wire(First), #{}),
    ?assertEqual(
        {error, proposals},
        fuin_group:handle(A2, Commit([{reference, Ref}, {reference, Ref}]), Known)
    ),
    ?assertEqual(
        {error, too_many},
        fuin_group:commit(A, Known#{proposals => [{psk, ~"one"}, {psk, ~"two"}, {psk, ~"three"}]})
    ).

%% A member cannot update itself in a commit it makes, in or out of the list.
own_update_test() ->
    {Suite, Alone} = created(1, #{}),
    Two = #{~"a" := A} = joined(Suite, Alone, ~"a", [~"b"], #{}),
    ?assertError(badarg, fuin_group:commit(A, #{proposals => [update]})),
    Proposed = proposed_by(Two, ~"a", update, #{}),
    {ok, #{commit := {public_message, #{content := #{content := {commit, Commit}}}}}, _} =
        fuin_group:commit(maps:get(~"a", Proposed), #{wire => public_message}),
    ?assertMatch(#{proposals := []}, Commit),
    {Moved, undefined} = committed(Proposed, ~"b", #{}),
    chatted(Moved),
    ?assertEqual(2, fuin_group:epoch(maps:get(~"a", Moved))).

%% Nothing of a group reaches an exception.
bare_test_() ->
    {Suite, Alone} = created(1, #{}),
    #{~"a" := A} = joined(Suite, Alone, ~"a", [~"b"], #{}),
    {KeyPackage, Private} = member(Suite, ~"c"),
    {ok, #{welcome := {welcome, Welcome}}, _} = fuin_group:commit(A, #{
        proposals => [{add, KeyPackage}]
    }),
    {ok, Message, _} = fuin_group:seal(A, ~"data", #{}),
    Broken = maps:remove(suite, groups_inside(A)),
    [
        ?_assertEqual(badarg, fuin_vectors:bare(fuin_group, Function, Args))
     || {Function, Args} <- [
            {create, [#{}, ~"group", KeyPackage, Private, #{}]},
            {create, [Suite, not_an_id, KeyPackage, Private, #{}]},
            {create, [Suite, ~"group", #{}, Private, #{}]},
            {create, [Suite, ~"group", KeyPackage, #{}, #{}]},
            {create, [Suite, ~"group", KeyPackage, Private#{encryption := not_a_key}, #{}]},
            {create, [Suite, ~"group", KeyPackage, Private, not_options]},
            {join, [not_a_welcome, KeyPackage, Private, #{}]},
            {join, [Welcome, #{}, Private, #{}]},
            {join, [Welcome, KeyPackage, #{}, #{}]},
            {join, [Welcome, KeyPackage, Private#{init := not_a_key}, #{}]},
            {handle, [not_a_group, Message, #{}]},
            {handle, [Broken, Message, #{}]},
            {handle, [A, {public_message, #{content => #{sender => {member, 0}}}}, #{}]},
            {propose, [not_a_group, update, #{}]},
            {propose, [Broken, update, #{}]},
            {propose, [A, not_a_proposal, #{}]},
            {propose, [A, {psk, not_an_id}, #{}]},
            {propose, [A, update, #{wire => not_a_wire}]},
            {commit, [not_a_group, #{}]},
            {commit, [Broken, #{}]},
            {commit, [A, #{proposals => not_a_list}]},
            {commit, [A, #{proposals => [{add, #{}}]}]},
            {commit, [A, #{padding => -1}]},
            {merge, [not_a_group]},
            {seal, [not_a_group, ~"data", #{}]},
            {seal, [Broken, ~"data", #{}]},
            {seal, [A, not_data, #{}]},
            {seal, [A, ~"data", #{padding => 70000}]},
            {id, [not_a_group]},
            {epoch, [not_a_group]},
            {me, [not_a_group]},
            {members, [not_a_group]},
            {tree, [not_a_group]},
            {authenticator, [not_a_group]},
            {export, [not_a_group, ~"label", ~"context", 32]},
            {export, [A, not_a_label, ~"context", 32]},
            {export, [A, ~"label", ~"context", -1]}
        ]
    ].

%% The group term is opaque. The tests that break one on purpose, or send what
%% this library would not, reach inside through a function the type checker
%% does not follow.
-spec groups_inside(fuin_group:t()) -> dynamic().
groups_inside(Group) ->
    binary_to_term(term_to_binary(Group)).

%% A message a member could send and this library would not make.
forged(Group, Content) ->
    #{
        suite := Suite,
        context := #{group_id := GroupId, epoch := Epoch} = Context,
        me := Me,
        signature_key := SignatureKey,
        secrets := #{membership := Key}
    } = groups_inside(Group),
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

%% Commits and proposals that are well formed and signed by a member, and
%% still not allowed.
forged_test_() ->
    Known = #{psks => #{~"id" => ~"a pre-shared key"}},
    {Suite, Alone} = created(1, #{}),
    Three = #{~"a" := A, ~"b" := B} = joined(Suite, Alone, ~"a", [~"b", ~"c"], #{}),
    #{signature_key := SignatureKey} = groups_inside(B),
    [_, _, {leaf, Mine} | _] = fuin_group:tree(B),
    Nonce = crypto:strong_rand_bytes(32),
    Psk = {psk, {external, ~"id", Nonce}},
    {Fresh, _} = fuin_hpke:derive_key_pair(Suite, crypto:strong_rand_bytes(32)),
    Update = fun(Change, Binding) ->
        {update,
            fuin_leaf_node:sign(
                Suite, SignatureKey, maps:merge(Mine#{source := update}, Change), Binding
            )}
    end,
    Commit = fun(Proposals) ->
        forged(B, {commit, #{proposals => [{proposal, P} || P <- Proposals], path => undefined}})
    end,
    {KeyPackage, _} = member(Suite, ~"d"),
    [
        ?_assertEqual({error, confirmation_tag}, fuin_group:handle(A, Commit([Psk]), Known)),
        ?_assertEqual(
            {error, confirmation_tag}, fuin_group:handle(A, Commit([{add, KeyPackage}]), #{})
        )
    ] ++
        [
            ?_assertEqual({error, Reason}, fuin_group:handle(A, Commit(Proposals), Known))
         || {Reason, Proposals} <- [
                {path, []},
                {path, [{remove, 2}]},
                {path, [{group_context_extensions, []}]},
                {proposals, [Psk, Psk]},
                {proposals, [{remove, 1}]},
                {proposals, [{remove, 2}, {remove, 2}]},
                {proposals, [{remove, 9}]},
                {proposals, [Update(#{encryption_key => Fresh}, {~"group", 1})]},
                {proposals, [{group_context_extensions, []}, {group_context_extensions, []}]},
                {proposals, [{external_init, ~"kem output"}]},
                {unsupported, [
                    {reinit, #{
                        group_id => ~"next", version => 1, cipher_suite => 1, extensions => []
                    }}
                ]},
                {psk, [{psk, {external, ~"id", ~"short"}}]},
                {psk, [{psk, {external, ~"unknown", Nonce}}]},
                {psk, [{psk, {resumption, application, ~"group", 9, Nonce}}]},
                {psk, [{psk, {resumption, application, ~"other", 1, Nonce}}]},
                {psk, [{psk, {resumption, reinit, ~"group", 1, Nonce}}]},
                {psk, [{psk, {resumption, branch, ~"group", 1, Nonce}}]},
                {extensions, [{group_context_extensions, [{16#F000, <<>>}]}]},
                {signature, [{add, KeyPackage#{leaf_node := Mine}}]},
                {source, [{add, KeyPackage#{leaf_node := Mine#{source := update}}}]}
            ]
        ] ++
        [
            ?_assertEqual(
                {error, unknown_proposal},
                fuin_group:handle(
                    A,
                    forged(
                        B, {commit, #{proposals => [{reference, ~"nothing"}], path => undefined}}
                    ),
                    #{}
                )
            )
        ] ++
        [
            begin
                {ok, {proposal, 1, Ref}, Waiting} = fuin_group:handle(
                    A, forged(B, Proposal), #{}
                ),
                [
                    ?_assertMatch({ok, #{dropped := [Ref]}, _}, fuin_group:commit(Waiting, #{})),
                    ?_assertEqual(
                        {error, Reason},
                        fuin_group:handle(
                            Waiting,
                            forged(
                                maps:get(~"c", Three),
                                {commit, #{proposals => [{reference, Ref}], path => undefined}}
                            ),
                            #{}
                        )
                    )
                ]
            end
         || {Reason, Proposal} <- [
                {proposals, {proposal, Update(#{}, {~"group", 1})}},
                {signature_key,
                    {proposal,
                        Update(
                            #{encryption_key => Fresh, signature_key => <<1, 0:248>>},
                            {~"group", 1}
                        )}},
                {signature, {proposal, Update(#{encryption_key => Fresh}, {~"group", 2})}},
                {signature, {proposal, Update(#{encryption_key => Fresh}, {~"other", 1})}},
                {invalid_key, {proposal, Update(#{encryption_key => ~"short"}, {~"group", 1})}},
                {credential,
                    {proposal,
                        Update(
                            #{encryption_key => Fresh, credential => {x509, [~"certificate"]}},
                            {~"group", 1}
                        )}},
                {extensions,
                    {proposal,
                        Update(
                            #{encryption_key => Fresh, extensions => [{16#F000, <<>>}]},
                            {~"group", 1}
                        )}}
            ]
        ] ++
        [
            begin
                {ok, {proposal, 1, _}, Ready} = fuin_group:handle(
                    A, forged(B, {proposal, Update(#{encryption_key => Fresh}, {~"group", 1})}), #{}
                ),
                ?_assertMatch({ok, #{dropped := []}, _}, fuin_group:commit(Ready, #{}))
            end
        ].

%% The example in the README, as it stands there.
readme_test() ->
    {ok, Suite} = fuin_suite:find(1),
    Forever = {0, 16#FFFFFFFFFFFFFFFF},
    {AliceKp, AlicePriv} = fuin_key_package:new(
        Suite, fuin_suite:key_pair(Suite), ~"alice", Forever
    ),
    {BobKp, BobPriv} = fuin_key_package:new(Suite, fuin_suite:key_pair(Suite), ~"bob", Forever),
    {ok, Alice0} = fuin_group:create(Suite, ~"a group id", AliceKp, AlicePriv, #{}),
    {ok, #{welcome := {welcome, Welcome}}, Waiting} =
        fuin_group:commit(Alice0, #{proposals => [{add, BobKp}]}),
    {ok, Alice1} = fuin_group:merge(Waiting),
    {ok, Bob1} = fuin_group:join(Welcome, BobKp, BobPriv, #{}),
    {ok, Message, _Alice2} = fuin_group:seal(Alice1, ~"hello", #{}),
    ?assertMatch({ok, {application, 0, ~"hello"}, _}, fuin_group:handle(Bob1, Message, #{})).

%% What waits and cannot be committed is left out, and the group goes on,
%% section 12.2. Each case: who commits, what was proposed and by whom, how
%% many proposals the commit names and what the others make of it.
dropped_test_() ->
    {Suite, Alone} = created(1, #{max_leaves => 4}),
    Three = #{~"b" := B} = joined(Suite, Alone, ~"a", [~"b", ~"c"], #{}),
    {_, Stranger} = fuin_suite:key_pair(Suite),
    {Unsigned, _} = fuin_key_package:new(
        Suite, {element(1, fuin_suite:key_pair(Suite)), Stranger}, ~"x", {0, 1 bsl 40}
    ),
    Pair = fuin_suite:key_pair(Suite),
    {Twin, _} = fuin_key_package:new(Suite, Pair, ~"d", {0, 1 bsl 40}),
    {Other, _} = fuin_key_package:new(Suite, Pair, ~"d", {0, 1 bsl 40}),
    Nowhere = {forged, forged(B, {proposal, {remove, 9}})},
    #{signature_key := Private, tree := Tree} = groups_inside(maps:get(~"c", Three)),
    {ok, #{signature_key := Public}} = fuin_tree:member(Tree, 2),
    {Again, _} = fuin_key_package:new(Suite, {Public, Private}, ~"c", {0, 1 bsl 40}),
    {Fifth, _} = member(Suite, ~"e"),
    [
        {Title, ?_test(went(Three, Who, Proposed, Named, Events))}
     || {Title, Who, Proposed, Named, Events} <- [
            {"a Remove wins the leaf from an Update", ~"a", [{~"c", update}, {~"b", {remove, 2}}],
                1, [{commit, 0}, {removed, 0}]},
            {"and in the other order", ~"a", [{~"b", {remove, 2}}, {~"c", update}], 1, [
                {commit, 0}, {removed, 0}
            ]},
            {"two Removes of one leaf", ~"c", [{~"a", {remove, 1}}, {~"c", {remove, 1}}], 1, [
                {commit, 2}, {removed, 2}
            ]},
            {"a Remove of the one who commits", ~"a", [{~"b", {remove, 0}}], 0, [
                {commit, 0}, {commit, 0}
            ]},
            {"a Remove of a leaf nobody is at", ~"a", [Nowhere], 0, [{commit, 0}, {commit, 0}]},
            {"two Updates from one member", ~"a", [{~"c", update}, {~"c", update}], 1, [
                {commit, 0}, {commit, 0}
            ]},
            {"a key package that does not check", ~"a",
                [{forged, forged(B, {proposal, {add, Unsigned}})}, {~"c", {remove, 1}}], 1, [
                    {commit, 0}, {removed, 0}
                ]},
            {"a PSK the one who commits does not hold", ~"a",
                [{~"b", {psk, ~"unknown"}}, {~"b", {extensions, []}}], 1, [
                    {commit, 0}, {commit, 0}
                ]},
            {"two sets of extensions", ~"a",
                [{~"b", {extensions, []}}, {~"c", {extensions, [{5, <<0>>}]}}], 1, [
                    {commit, 0}, {commit, 0}
                ]},
            {"two key packages of one client", ~"a",
                [{~"b", {add, Twin}}, {~"c", {add, Other}}, {~"b", {remove, 2}}, {~"c", update}], 2,
                [{commit, 0}, {removed, 0}]},
            {"a member who is removed and comes back, and a PSK nobody holds", ~"a",
                [{~"b", {remove, 2}}, {~"a", {add, Again}}, {~"b", {psk, ~"unknown"}}], 2, [
                    {commit, 0}, {removed, 0}
                ]},
            {"more new members than there is room for", ~"a",
                [{~"b", {add, Twin}}, {~"c", {add, Fifth}}, {~"b", {psk, ~"unknown"}}], 1, [
                    {commit, 0}, {commit, 0}
                ]},
            {"nothing wrong", ~"b", [{~"c", update}, {~"a", {add, Twin}}], 2, [
                {commit, 1}, {commit, 1}
            ]}
        ]
    ].

went(Groups0, Who, Proposed, Named, Events) ->
    Public = #{wire => public_message},
    Groups = spread(Groups0, Proposed),
    {ok, #{commit := Commit, dropped := Dropped}, Staged} = fuin_group:commit(
        maps:get(Who, Groups), Public
    ),
    {public_message, #{content := #{content := {commit, #{proposals := Proposals}}}}} = Commit,
    {ok, Mine} = fuin_group:merge(Staged),
    Others = [
        fuin_group:handle(Group, wire(Commit), #{})
     || Name := Group <- Groups, Name =/= Who
    ],
    ?assertEqual(Events, lists:sort([Event || {ok, Event, _} <- Others])),
    ?assertEqual(Named, length(Proposals)),
    ?assertEqual(length(Proposed), Named + length(Dropped)),
    agreed(
        maps:from_list(
            [{0, Mine} | lists:enumerate(1, [Next || {ok, {commit, _}, Next} <- Others])]
        )
    ).

spread(Groups, []) ->
    Groups;
spread(Groups, [{forged, Message} | Rest]) ->
    spread(#{Name => heard(Group, [Message]) || Name := Group <- Groups}, Rest);
spread(Groups, [{Who, Proposal} | Rest]) ->
    spread(proposed_by(Groups, Who, Proposal, #{wire => public_message}), Rest).

heard(Group, []) ->
    Group;
heard(Group, [Message | Rest]) ->
    {ok, {proposal, _, _}, Next} = fuin_group:handle(Group, Message, #{}),
    heard(Next, Rest).

%% A member who is removed is told so, also when it lacks a PSK of the commit
%% or the Remove came by reference.
removed_test() ->
    Known = #{psks => #{~"id" => ~"a pre-shared key"}},
    {Suite, Alone} = created(1, #{}),
    #{~"a" := A, ~"b" := B, ~"c" := C} = joined(Suite, Alone, ~"a", [~"b", ~"c"], #{}),
    {ok, #{commit := Commit}, _} = fuin_group:commit(A, Known#{
        wire => public_message, proposals => [{remove, 2}, {psk, ~"id"}]
    }),
    ?assertMatch({ok, {removed, 0}, _}, fuin_group:handle(C, wire(Commit), #{})),
    ?assertEqual({error, psk}, fuin_group:handle(B, wire(Commit), #{})),
    ?assertMatch({ok, {commit, 0}, _}, fuin_group:handle(B, wire(Commit), Known)),
    {ok, Proposal, _} = fuin_group:propose(B, {remove, 2}, #{wire => public_message}),
    {ok, #{commit := ByRef}, _} = fuin_group:commit(heard(A, [wire(Proposal)]), #{}),
    ?assertMatch(
        {ok, {removed, 0}, _}, fuin_group:handle(heard(C, [wire(Proposal)]), wire(ByRef), #{})
    ),
    ?assertEqual({error, unknown_proposal}, fuin_group:handle(C, wire(ByRef), #{})).

%% The private keys must be the ones the key package names, both of them.
owned_test() ->
    {Suite, #{~"a" := A}} = created(1, #{}),
    {KeyPackage, Private} = member(Suite, ~"b"),
    {_, #{signature := Signature, encryption := Encryption}} = member(Suite, ~"c"),
    ?assertEqual(
        {error, not_for_me},
        fuin_group:create(Suite, ~"g", KeyPackage, Private#{signature := Signature}, #{})
    ),
    ?assertEqual(
        {error, not_for_me},
        fuin_group:create(Suite, ~"g", KeyPackage, Private#{encryption := Encryption}, #{})
    ),
    {ok, #{welcome := {welcome, Welcome}}, _} = fuin_group:commit(A, #{
        proposals => [{add, KeyPackage}]
    }),
    ?assertEqual(
        {error, not_for_me},
        fuin_group:join(Welcome, KeyPackage, Private#{signature := Signature}, #{})
    ),
    ?assertEqual(
        {error, not_for_me},
        fuin_group:join(Welcome, KeyPackage, Private#{encryption := Encryption}, #{})
    ),
    ?assertMatch({ok, _}, fuin_group:join(Welcome, KeyPackage, Private, #{})).

%% A leaf stays in the tree after the key package it came in has run out.
outlived_test() ->
    {Suite, Alone} = created(1, #{}),
    #{~"a" := A, ~"b" := B} = joined(Suite, Alone, ~"a", [~"b"], #{}),
    Late = 1 bsl 41,
    {ok, #{commit := Commit}, _} = fuin_group:commit(A, #{
        now => Late, wire => public_message, proposals => [{extensions, []}]
    }),
    ?assertMatch({ok, {commit, 0}, _}, fuin_group:handle(B, wire(Commit), #{now => Late})),
    {KeyPackage, _} = member(Suite, ~"c"),
    ?assertEqual(
        {error, lifetime}, fuin_group:commit(A, #{now => Late, proposals => [{add, KeyPackage}]})
    ),
    {ok, #{commit := Add}, _} = fuin_group:commit(A, #{
        wire => public_message, proposals => [{add, KeyPackage}]
    }),
    ?assertEqual({error, lifetime}, fuin_group:handle(B, wire(Add), #{now => Late})),
    ?assertMatch({ok, {commit, 0}, _}, fuin_group:handle(B, wire(Add), #{})).

%% A Welcome that someone made up, one way to be wrong at a time.
-spec made_up(fuin_group:t(), fuin_wire:key_package(), dynamic(), binary() | undefined) ->
    fuin_wire:welcome().
made_up(Group, KeyPackage, Change, PathSecret) ->
    #{suite := Suite, context := Context, tree := Tree, me := Me, tag := Tag} =
        Inside = groups_inside(Group),
    SignatureKey = maps:get(signature_key, maps:merge(Inside, Change)),
    GroupInfo = maps:merge(
        #{
            group_context => maps:merge(Context, maps:get(context, Change, #{})),
            extensions => [{2, fuin_encode:ratchet_tree(fuin_tree:to_nodes(Tree))}],
            confirmation_tag => Tag,
            signer => Me,
            signature => <<>>
        },
        maps:with([signer, extensions], Change)
    ),
    fuin_welcome:seal(
        Suite,
        fuin_welcome:sign(Suite, SignatureKey, GroupInfo),
        crypto:strong_rand_bytes(32),
        fuin_key_schedule:psk_secret(Suite, []),
        [],
        [{KeyPackage, PathSecret}]
    ).

join_test_() ->
    {Suite, Alone} = created(1, #{}),
    {KeyPackage, Private} = member(Suite, ~"b"),
    {Other, Unrelated} = member(Suite, ~"c"),
    {ok, _, Staged} = fuin_group:commit(maps:get(~"a", Alone), #{
        proposals => [{add, KeyPackage}]
    }),
    {ok, A} = fuin_group:merge(Staged),
    {_, Stranger} = fuin_suite:key_pair(Suite),
    Required =
        {3,
            fuin_encode:required_capabilities(#{
                extensions => [], proposals => [], credentials => [2]
            })},
    #{tree := Tree} = groups_inside(A),
    [{leaf, Leaf} | Nodes] = fuin_tree:to_nodes(Tree),
    Unsigned = [{leaf, Leaf#{signature := binary:copy(<<1>>, 64)}} | Nodes],
    {ok, Spoiled} = fuin_tree:from_nodes(Unsigned),
    [Middle, {leaf, Second}] = Nodes,
    Miscoded = [{leaf, Leaf}, Middle, {leaf, Second#{signature_key := <<1, 0:248>>}}],
    {ok, Squeezed} = fuin_tree:from_nodes(Miscoded),
    [
        ?_assertEqual(
            {error, Reason},
            fuin_group:join(made_up(A, KeyPackage, Change, PathSecret), KeyPackage, Private, #{})
        )
     || {Reason, Change, PathSecret} <- [
            {signature,
                #{
                    extensions => [{2, fuin_encode:ratchet_tree(Unsigned)}],
                    context => #{tree_hash => fuin_tree:hash(Suite, Spoiled)}
                },
                undefined},
            {confirmation_tag, #{}, undefined},
            {path_secret, #{}, crypto:strong_rand_bytes(32)},
            {path_secret, #{}, ~"short"},
            {cipher_suite, #{context => #{cipher_suite => 3}}, undefined},
            {extensions, #{context => #{extensions => [{16#F000, <<>>}]}}, undefined},
            {extensions, #{context => #{extensions => [{2, <<>>}]}}, undefined},
            {capabilities, #{context => #{extensions => [Required]}}, undefined},
            {tree_hash, #{context => #{tree_hash => binary:copy(<<0>>, 32)}}, undefined},
            {signer, #{signer => 5}, undefined},
            {signer, #{signer => 1 bsl 31}, undefined},
            {signature, #{signer => 1}, undefined},
            {signature, #{signature_key => Stranger}, undefined},
            {signature_key,
                #{
                    extensions => [{2, fuin_encode:ratchet_tree(Miscoded)}],
                    context => #{tree_hash => fuin_tree:hash(Suite, Squeezed)}
                },
                undefined},
            {no_tree, #{extensions => []}, undefined},
            {malformed, #{extensions => [{2, ~"not a tree"}]}, undefined}
        ]
    ] ++
        [
            ?_assertEqual(
                {error, not_a_member},
                fuin_group:join(made_up(A, Other, #{}, undefined), Other, Unrelated, #{})
            ),
            ?_assertEqual(
                {error, cipher_suite},
                fuin_group:join(
                    made_up(A, KeyPackage, #{}, undefined),
                    KeyPackage#{cipher_suite := 99},
                    Private,
                    #{}
                )
            )
        ].

%% A commit whose new leaf is not one a commit may carry.
path_leaf_test() ->
    {Suite, Alone} = created(1, #{}),
    #{~"a" := A, ~"b" := B} = joined(Suite, Alone, ~"a", [~"b"], #{}),
    #{tree := Tree, keys := Keys, me := Me, signature_key := SignatureKey, context := Context} =
        groups_inside(B),
    {ok, Mine} = fuin_tree:member(Tree, Me),
    #{epoch := Epoch} = Context,
    #{path := Path} = fuin_treekem:encap(
        Suite,
        Tree,
        Keys,
        Me,
        Mine#{credential := {x509, [~"certificate"]}},
        SignatureKey,
        Context#{epoch := Epoch + 1, tree_hash := <<>>},
        []
    ),
    ?assertEqual(
        {error, credential},
        fuin_group:handle(A, forged(B, {commit, #{proposals => [], path => Path}}), #{})
    ).

%% An option that the call does not take is an error, not a thing ignored.
option_test_() ->
    {Suite, Alone} = created(1, #{}),
    #{~"a" := A} = joined(Suite, Alone, ~"a", [~"b"], #{}),
    {KeyPackage, Private} = member(Suite, ~"c"),
    {ok, #{welcome := {welcome, Welcome}}, _} = fuin_group:commit(A, #{
        proposals => [{add, KeyPackage}]
    }),
    {ok, Message, _} = fuin_group:seal(A, ~"data", #{}),
    [
        ?_assertEqual(badarg, fuin_vectors:bare(fuin_group, Function, Args))
     || {Function, Args} <- [
            {create, [Suite, ~"group", KeyPackage, Private, #{psks => #{}}]},
            {create, [Suite, ~"group", KeyPackage, Private, #{tree => []}]},
            {create, [Suite, ~"group", KeyPackage, Private, #{max_leaves => infinity}]},
            {create, [Suite, ~"group", KeyPackage, Private, #{max_leaves => 0}]},
            {create, [Suite, ~"group", KeyPackage, Private, #{max_leaves => 1 bsl 32 + 1}]},
            {create, [Suite, ~"group", KeyPackage, Private, #{max_proposals => infinity}]},
            {create, [Suite, ~"group", KeyPackage, Private, #{max_proposals => 0}]},
            {create, [Suite, ~"group", KeyPackage, Private, #{kept_epochs => infinity}]},
            {create, [Suite, ~"group", KeyPackage, Private, #{kept_epochs => 0}]},
            {join, [Welcome, KeyPackage, Private, #{max_leaves => 1.5}]},
            {join, [Welcome, KeyPackage, Private, #{now => 1}]},
            {join, [Welcome, KeyPackage, Private, #{extensions => []}]},
            {handle, [A, Message, #{wire => public_message}]},
            {handle, [A, Message, #{tree => []}]},
            {propose, [A, update, #{psks => #{}}]},
            {propose, [A, update, #{path => true}]},
            {commit, [A, #{tree => []}]},
            {commit, [A, #{extensions => []}]},
            {commit, [A, #{max_leaves => 4}]},
            {seal, [A, ~"data", #{wire => public_message}]},
            {seal, [A, ~"data", #{now => 1}]},
            {discard, [not_a_group]}
        ]
    ].

%% Many epochs of whatever comes: members propose at random, one of them
%% commits with more of its own, some are removed and some join, and after
%% every commit all who are in the group agree on it and can talk. The choices
%% are the same on every run, the keys are not.
soak_test_() ->
    [
        {timeout, 600,
            {integer_to_list(Id), fun() ->
                _ = rand:seed(exsss, {Id, 2, 3}),
                {Suite, Alone} = created(Id, #{}),
                soaked(Suite, plain, Alone, 1, Rounds)
            end}}
     || {Id, Rounds} <- [{1, 150}, {2, 20}, {3, 60}, {4, 30}, {5, 10}, {6, 30}, {7, 12}]
    ].

%% The same with both types of credential, and members who list one of them
%% or both: what waits can be proposals that do not go together.
blend_test_() ->
    [
        {timeout, 600,
            {integer_to_list(Seed), fun() ->
                _ = rand:seed(exsss, {Seed, 5, 8}),
                {ok, Suite} = fuin_suite:find(1),
                {KeyPackage, Private} = versed(Suite, ~"a"),
                {ok, Group} = fuin_group:create(Suite, ~"group", KeyPackage, Private, #{}),
                soaked(Suite, blend, #{~"a" => Group}, 1, 120)
            end}}
     || Seed <- [1, 2, 3]
    ].

soaked(_, _, _, _, 0) ->
    ok;
soaked(Suite, Mode, Groups, Fresh, Left) ->
    Known = #{psks => #{~"id" => ~"a pre-shared key"}},
    {Groups1, Offered, Fresh1} = offered(Suite, Mode, Groups, #{}, Fresh, busy(Mode)),
    Who = pick(maps:keys(Groups1)),
    {Inline, Offered1, Fresh2} = extra(Suite, Mode, Groups1, Who, Offered, Fresh1),
    Committer = maps:get(Who, Groups1),
    Waiting = fuin_group:proposals(Committer),
    {ok, #{commit := Commit, welcome := Welcome, dropped := Dropped}, Staged} = fuin_group:commit(
        Committer,
        Known#{wire => format(), path => rand:uniform(2) =:= 1, proposals => Inline}
    ),
    spared(Waiting, Inline, fuin_group:me(Committer), Dropped, Welcome),
    {ok, Mine} = fuin_group:merge(Staged),
    ?assertEqual(ok, fuin_leaf_node:typed([Leaf || {_, Leaf} <- fuin_group:members(Mine)])),
    Results = [
        {Name, fuin_group:handle(Group, wire(Commit), Known)}
     || Name := Group <- Groups1, Name =/= Who
    ],
    ?assertEqual([], [{Name, Reason} || {Name, {error, Reason}} <- Results]),
    Stayed = #{Name => Next || {Name, {ok, {commit, _}, Next}} <- Results},
    Groups2 = maps:merge(Stayed#{Who => Mine}, entered(Welcome, Offered1, Known)),
    ?assertEqual(map_size(Groups2), length(fuin_group:members(Mine))),
    agreed(Groups2),
    soaked(Suite, Mode, said(Groups2, pick(maps:keys(Groups2)), ~"soak"), Fresh2, Left - 1).

%% A commit takes in a new member if an Add waits, and the last Update of
%% every member it leaves in: a proposal that does not go with the others
%% costs no more than itself. The Updates here all list what the leaf before
%% them did, so none of them is the one that does not go.
spared(Waiting, Inline, Me, Dropped, Welcome) ->
    Adds = [Ref || {Ref, _, {add, _}} <- Waiting] ++ [inline || {add, _} <- Inline],
    ?assertEqual(Adds =/= [], Welcome =/= undefined),
    Removed = [Leaf || {_, _, {remove, Leaf}} <- Waiting] ++ [Leaf || {remove, Leaf} <- Inline],
    Last = #{Sender => Ref || {Ref, Sender, {update, _}} <- Waiting},
    ?assertEqual([], [
        Ref
     || Sender := Ref <- Last,
        Sender =/= Me,
        not lists:member(Sender, Removed),
        lists:member(Ref, Dropped)
    ]).

%% A new member the group can take as it is: one who lists what its members
%% hold, with a credential they all list.
fresh(Suite, plain, _, Name) ->
    member(Suite, Name);
fresh(Suite, blend, Groups, Name) ->
    [Any | _] = maps:keys(Groups),
    Leaves = [Leaf || {_, Leaf} <- fuin_group:members(maps:get(Any, Groups))],
    Narrow = [] =/= [Leaf || #{capabilities := #{credentials := [1]}} = Leaf <- Leaves],
    Chained = [] =/= [Leaf || #{credential := {x509, _}} = Leaf <- Leaves],
    case pick([plain || not Chained] ++ [chained || not Narrow] ++ [versed]) of
        plain -> member(Suite, Name);
        chained -> certified(Suite, Name, [basic, x509]);
        versed -> versed(Suite, Name)
    end.

pick(List) ->
    lists:nth(rand:uniform(length(List)), List).

format() ->
    pick([public_message, private_message]).

%% How many proposals a round has and what each is. With both types of
%% credential there are more of them, and more Adds, so that Adds that do not
%% go together come to wait at the same time.
busy(plain) -> rand:uniform(4) - 1;
busy(blend) -> rand:uniform(5).

chance(plain) -> rand:uniform(5);
chance(blend) -> pick([1, 2, 3, 3, 3, 4, 5]).

%% Whom to propose to remove. With both types of credential, one of those
%% who keep the other type out, if there is one: a member who lists one type,
%% or one with a certificate. So the group is often one that an Add of
%% either type suits, and both come to wait.
target(plain, Groups) ->
    pick(maps:keys(Groups));
target(blend, Groups) ->
    case [Name || Name := Group <- Groups, odd(Group)] of
        [] -> pick(maps:keys(Groups));
        Odd -> pick(Odd)
    end.

odd(Group) ->
    {_, Leaf} = lists:keyfind(fuin_group:me(Group), 1, fuin_group:members(Group)),
    case Leaf of
        #{credential := {x509, _}} -> true;
        #{capabilities := #{credentials := [1]}} -> true;
        #{} -> false
    end.

%% Some members propose something.
offered(_, _, Groups, Offered, Fresh, 0) ->
    {Groups, Offered, Fresh};
offered(Suite, Mode, Groups, Offered, Fresh, Left) ->
    Names = maps:keys(Groups),
    {Proposal, Offered1, Fresh1} =
        case chance(Mode) of
            1 ->
                {update, Offered, Fresh};
            2 ->
                {{remove, fuin_group:me(maps:get(target(Mode, Groups), Groups))}, Offered, Fresh};
            3 when map_size(Groups) < 10 ->
                Name = <<"n", (integer_to_binary(Fresh))/binary>>,
                {KeyPackage, Private} = fresh(Suite, Mode, Groups, Name),
                {{add, KeyPackage}, Offered#{Name => {KeyPackage, Private}}, Fresh + 1};
            4 ->
                {{resumption, fuin_group:epoch(maps:get(pick(Names), Groups))}, Offered, Fresh};
            _ ->
                {{psk, ~"id"}, Offered, Fresh}
        end,
    Proposed = proposed_by(Groups, pick(Names), Proposal, #{
        wire => format(), psks => #{~"id" => ~"a pre-shared key"}
    }),
    offered(Suite, Mode, Proposed, Offered1, Fresh1, Left - 1).

%% What the one who commits adds of its own: at most one new member and at
%% most one removal.
extra(Suite, Mode, Groups, Who, Offered, Fresh) ->
    Others = [fuin_group:me(Group) || Name := Group <- Groups, Name =/= Who],
    Removal =
        case {rand:uniform(3), Others} of
            {1, [_ | _]} -> [{remove, pick(Others)}];
            {_, _} -> []
        end,
    case rand:uniform(2) =:= 1 andalso map_size(Groups) < 10 of
        true ->
            Name = <<"n", (integer_to_binary(Fresh))/binary>>,
            {KeyPackage, Private} = fresh(Suite, Mode, Groups, Name),
            {[{add, KeyPackage} | Removal], Offered#{Name => {KeyPackage, Private}}, Fresh + 1};
        false ->
            {Removal, Offered, Fresh}
    end.

%% Those of the ones on offer that the commit took in.
entered(undefined, _, _) ->
    #{};
entered(Welcome, Offered, Known) ->
    {welcome, Sealed} = wire(Welcome),
    maps:from_list([
        {Name, Group}
     || Name := {KeyPackage, Private} <- Offered,
        {ok, Group} <- [taken_in(Sealed, KeyPackage, Private, Known)]
    ]).

taken_in(Welcome, KeyPackage, Private, Known) ->
    case fuin_group:join(Welcome, KeyPackage, Private, Known) of
        {ok, Group} -> {ok, Group};
        {error, not_for_me} -> none
    end.

%% Of two Updates from one member the later is the one to commit, section
%% 12.2.
latest_test() ->
    {Suite, Alone} = created(1, #{}),
    #{~"a" := A, ~"c" := C} = joined(Suite, Alone, ~"a", [~"b", ~"c"], #{}),
    Public = #{wire => public_message},
    {ok, Early, C1} = fuin_group:propose(C, update, Public),
    {ok, Late, C2} = fuin_group:propose(C1, update, Public),
    {ok, {proposal, 2, First}, A1} = fuin_group:handle(A, wire(Early), #{}),
    {ok, {proposal, 2, _}, A2} = fuin_group:handle(A1, wire(Late), #{}),
    {ok, #{commit := Commit, dropped := Dropped}, _} = fuin_group:commit(A2, Public),
    ?assertEqual([First], Dropped),
    ?assertMatch({ok, {commit, 0}, _}, fuin_group:handle(C2, wire(Commit), #{})).

%% What a member will not send.
unsent_test_() ->
    {Suite, Alone} = created(1, #{}),
    #{~"a" := A} = joined(Suite, Alone, ~"a", [~"b"], #{}),
    {KeyPackage, Mine} = member(Suite, ~"c"),
    {_, Stranger} = fuin_suite:key_pair(Suite),
    {Unsigned, _} = fuin_key_package:new(
        Suite, {element(1, fuin_suite:key_pair(Suite)), Stranger}, ~"x", {0, 1 bsl 40}
    ),
    #{leaf_node := Leaf} = KeyPackage,
    Twice = KeyPackage#{leaf_node := Leaf#{extensions := [{16#F000, <<>>}, {16#F000, <<>>}]}},
    [
        [
            ?_assertEqual({error, Reason}, fuin_group:propose(A, Proposal, #{})),
            ?_assertEqual({error, Reason}, fuin_group:commit(A, #{proposals => [Proposal]}))
        ]
     || {Reason, Proposal} <- [
            {malformed, {extensions, [{5, <<0>>}, {5, <<0>>}]}},
            {malformed, {extensions, [{3, <<0, 0, 0>>}, {3, <<0, 0, 0>>}]}},
            {extensions, {extensions, [{7, <<>>}]}},
            {proposals, {remove, 9}},
            {signature, {add, Unsigned}},
            {malformed, {add, Twice}}
        ]
    ] ++
        [
            ?_assertEqual(
                {error, lifetime},
                fuin_group:propose(A, {add, KeyPackage}, #{now => 1 bsl 41})
            ),
            ?_assertMatch({ok, _, _}, fuin_group:propose(A, {add, KeyPackage}, #{now => 5})),
            ?_assertEqual(
                {error, malformed},
                fuin_group:commit(A, #{
                    proposals => [{remove, 1}, {extensions, [{5, <<0>>}, {5, <<0>>}]}]
                })
            ),
            ?_assertEqual(
                {error, extensions},
                fuin_group:create(Suite, ~"g", KeyPackage, Mine, #{
                    extensions => [{5, <<0>>}, {5, <<0>>}]
                })
            )
        ].

%% A member who is removed still checks what it can of the commit that
%% removes it: that there is a path, and that the leaf in it is the sender's.
leaving_test_() ->
    {Suite, Alone} = created(1, #{}),
    #{~"b" := B, ~"c" := C} = joined(Suite, Alone, ~"a", [~"b", ~"c"], #{}),
    #{tree := Tree, keys := Keys, me := Me, signature_key := SignatureKey, context := Context} =
        groups_inside(B),
    {ok, Mine} = fuin_tree:member(Tree, Me),
    #{epoch := Epoch} = Context,
    Pathed = fun(Template) ->
        #{path := Path} = fuin_treekem:encap(
            Suite,
            fuin_tree:remove(Tree, 2),
            Keys,
            Me,
            Template,
            SignatureKey,
            Context#{epoch := Epoch + 1, tree_hash := <<>>},
            []
        ),
        Path
    end,
    Good = #{leaf_node := Leaf} = Pathed(Mine),
    Removal = fun(Path) ->
        forged(B, {commit, #{proposals => [{proposal, {remove, 2}}], path => Path}})
    end,
    [
        ?_assertMatch({ok, {removed, 1}, _}, fuin_group:handle(C, Removal(Good), #{})),
        ?_assertEqual({error, path}, fuin_group:handle(C, Removal(undefined), #{})),
        ?_assertEqual(
            {error, credential},
            fuin_group:handle(
                C, Removal(Pathed(Mine#{credential := {x509, [~"certificate"]}})), #{}
            )
        ),
        ?_assertEqual(
            {error, signature},
            fuin_group:handle(
                C, Removal(Good#{leaf_node := Leaf#{signature := binary:copy(<<1>>, 64)}}), #{}
            )
        ),
        ?_assertEqual(
            {error, source},
            fuin_group:handle(C, Removal(Good#{leaf_node := Mine}), #{})
        )
    ].

%% What the defaults are, and what a group is like right after it is made.
defaults_test_() ->
    {Suite, #{~"a" := A0}} = created(1, #{}),
    {KeyPackage, Private} = member(Suite, ~"b"),
    {ok, #{welcome := {welcome, Welcome}}, Staged} = fuin_group:commit(A0, #{
        proposals => [{add, KeyPackage}], path => false
    }),
    {ok, A1} = fuin_group:merge(Staged),
    {ok, B1} = fuin_group:join(Welcome, KeyPackage, Private, #{}),
    {ok, #{commit := Commit}, _} = fuin_group:commit(B1, #{wire => public_message}),
    Full = filled(A1, 1024),
    Four = epochs(#{~"a" => A0}, 4),
    Old = maps:get(~"a", Four),
    Sized = fun(Opts) ->
        {ok, {private_message, #{ciphertext := Ciphertext}}, _} = fuin_group:seal(
            A1, ~"data", Opts
        ),
        byte_size(Ciphertext)
    end,
    [
        {"the first member holds the key of its first leaf",
            ?_assertMatch({ok, {commit, 1}, _}, fuin_group:handle(A1, wire(Commit), #{}))},
        {"a key package that has run out makes no group",
            ?_assertEqual(
                {error, lifetime},
                fuin_group:create(Suite, ~"group", KeyPackage, Private, #{now => 1 bsl 41})
            )},
        {"1024 proposals and no more",
            ?_assertEqual({error, too_many}, fuin_group:propose(Full, {psk, ~"more"}, #{}))},
        {"four epochs and no more", [
            ?_assertMatch({ok, _, _}, fuin_group:commit(Old, #{proposals => [{resumption, 1}]})),
            ?_assertEqual(
                {error, psk}, fuin_group:commit(Old, #{proposals => [{resumption, 0}]})
            )
        ]},
        {"no padding", [
            ?_assertEqual(Sized(#{padding => 0}), Sized(#{})),
            ?_assertEqual(Sized(#{padding => 0}) + 7, Sized(#{padding => 7}))
        ]}
    ].

epochs(Groups, 0) ->
    Groups;
epochs(Groups, Left) ->
    {Next, undefined} = committed(Groups, ~"a", #{}),
    epochs(Next, Left - 1).

filled(Group, 0) ->
    Group;
filled(Group, Left) ->
    {ok, _, Next} = fuin_group:propose(Group, {psk, integer_to_binary(Left)}, #{}),
    filled(Next, Left - 1).

%% New extensions bind every member, and not only the first.
everyone_test() ->
    {ok, Suite} = fuin_suite:find(1),
    {KeyPackage, Private} = able(Suite, ~"a"),
    {ok, Group} = fuin_group:create(Suite, ~"group", KeyPackage, Private, #{}),
    Asked = {extensions, [asked()]},
    ?assertMatch({ok, _, _}, fuin_group:commit(Group, #{proposals => [Asked]})),
    #{~"a" := A} = joined(Suite, #{~"a" => Group}, ~"a", [~"b"], #{}),
    ?assertEqual({error, capabilities}, fuin_group:commit(A, #{proposals => [Asked]})).

%% A member who can take a proposal of a type of its own, and the extension
%% that asks every member for it.
able(Suite, Name) ->
    {Plain, #{signature := SignatureKey} = Private} = member(Suite, Name),
    #{leaf_node := #{capabilities := Capabilities} = Leaf} = Plain,
    Able = Plain#{
        leaf_node := fuin_leaf_node:sign(
            Suite, SignatureKey, Leaf#{capabilities := Capabilities#{proposals := [16#F000]}}, none
        )
    },
    KeyPackage = Able#{
        signature := fuin_crypto:sign_with_label(
            Suite, SignatureKey, ~"KeyPackageTBS", fuin_encode:key_package_tbs(Able)
        )
    },
    {KeyPackage, Private}.

asked() ->
    {3,
        fuin_encode:required_capabilities(#{
            extensions => [], proposals => [16#F000], credentials => []
        })}.

%% A proposal that comes twice waits once, and a commit names it once.
twice_test_() ->
    {Suite, Alone} = created(1, #{max_leaves => 3}),
    #{~"a" := A, ~"b" := B} = joined(Suite, Alone, ~"a", [~"b"], #{}),
    {KeyPackage, _} = member(Suite, ~"c"),
    {ok, Message, _} = fuin_group:propose(B, {add, KeyPackage}, #{wire => public_message}),
    {ok, {proposal, 1, Ref}, Once} = fuin_group:handle(A, wire(Message), #{}),
    {ok, {proposal, 1, Ref}, Twice} = fuin_group:handle(Once, wire(Message), #{}),
    Named = fun(Proposals) ->
        forged(B, {commit, #{proposals => Proposals, path => undefined}})
    end,
    [
        ?_assertEqual(Once, Twice),
        {"the same reference twice",
            ?_assertEqual(
                {error, proposals},
                fuin_group:handle(Once, Named([{reference, Ref}, {reference, Ref}]), #{})
            )},
        {"a Remove of nobody",
            ?_assertEqual(
                {error, proposals}, fuin_group:handle(A, Named([{proposal, {remove, 9}}]), #{})
            )},
        {"a tree that would be wider than three leaves", [
            ?_assertEqual(
                {error, too_large}, fuin_group:commit(A, #{proposals => [{add, KeyPackage}]})
            ),
            ?_assertEqual(
                {error, too_large}, fuin_group:handle(Once, Named([{reference, Ref}]), #{})
            ),
            ?_assertMatch({ok, #{dropped := [Ref]}, _}, fuin_group:commit(Once, #{})),
            ?_assertMatch({ok, _, _}, fuin_group:commit(B, #{proposals => [{add, KeyPackage}]}))
        ]}
    ].

%% A commit leaves out exactly the waiting proposals that cannot go in, and
%% takes the rest.
sifted_test_() ->
    {Suite, Alone} = created(1, #{max_leaves => 4}),
    Three = #{~"b" := B, ~"c" := C} = joined(Suite, Alone, ~"a", [~"b", ~"c"], #{}),
    #{
        context := #{group_id := GroupId},
        tree := Tree,
        signature_key := Private
    } = groups_inside(C),
    {ok, #{encryption_key := Held}} = fuin_tree:member(Tree, 1),
    {ok, #{signature_key := Public} = Current} = fuin_tree:member(Tree, 2),
    {Fresh, _} = fuin_hpke:derive_key_pair(Suite, crypto:strong_rand_bytes(fuin_suite:nh(Suite))),
    Update = fun(Leaf) ->
        Signed = fuin_leaf_node:sign(Suite, Private, Leaf#{source := update}, {GroupId, 2}),
        {forged, forged(C, {proposal, {update, Signed}})}
    end,
    Claiming = Update(Current#{encryption_key := Fresh, extensions := [{16#F000, <<>>}]}),
    Taken = Update(Current#{encryption_key := Held}),
    {_, Stranger} = fuin_suite:key_pair(Suite),
    {Unsigned, _} = fuin_key_package:new(
        Suite, {element(1, fuin_suite:key_pair(Suite)), Stranger}, ~"x", {0, 1 bsl 40}
    ),
    {Again, _} = fuin_key_package:new(Suite, {Public, Private}, ~"c", {0, 1 bsl 40}),
    {Short, _} = fuin_key_package:new(Suite, fuin_suite:key_pair(Suite), ~"s", {0, 100}),
    {Fourth, _} = member(Suite, ~"d"),
    {Fifth, _} = member(Suite, ~"e"),
    Unknown = fuin_encode:required_capabilities(#{
        extensions => [16#F000], proposals => [], credentials => []
    }),
    Known = #{psks => #{~"id" => ~"a pre-shared key"}},
    {Wide, Lone} = created(1, #{max_leaves => 8}),
    Two = joined(Wide, Lone, ~"a", [~"b"], #{}),
    Many = [{add, element(1, member(Wide, <<"n", N>>))} || N <- lists:seq($1, $7)],
    [
        {Title, ?_test(sifted(Groups, Marked, Opts))}
     || {Title, Groups, Marked, Opts} <- [
            {"extensions a member cannot live with", Three,
                [{{~"b", {extensions, [{3, Unknown}]}}, go}, {{~"c", {add, Fourth}}, stay}], #{}},
            {"extensions of the one who commits", Three,
                [{{~"b", {psk, ~"unknown"}}, go}, {{~"c", update}, stay}], #{
                    proposals => [{extensions, [{5, <<0>>}]}]
                }},
            {"an Update that claims more than its capabilities", Three,
                [{Claiming, go}, {{~"b", {add, Fourth}}, stay}], #{}},
            {"an Update with the key of another leaf", Three,
                [{Taken, go}, {{~"b", {add, Fourth}}, stay}], #{}},
            {"a key package signed with the key of a member", Three,
                [{{~"b", {add, Again}}, go}, {{~"c", {add, Fourth}}, stay}], #{}},
            {"a key package that does not check", Three,
                [
                    {{forged, forged(B, {proposal, {add, Unsigned}})}, go},
                    {{~"c", {add, Fourth}}, stay}
                ],
                #{}},
            {"a key package that has run out", Three,
                [{{~"b", {add, Short}}, go}, {{~"c", update}, stay}], #{now => 200}},
            {"an Update of the one who commits", Three,
                [{{~"a", update}, go}, {{~"b", {add, Fourth}}, stay}], #{}},
            {"a PSK that is held beside one that is not", Three,
                [{{~"b", {psk, ~"id"}}, stay}, {{~"c", {psk, ~"unknown"}}, go}], Known},
            {"no room beside the member the one who commits adds", Three,
                [{{~"b", {add, Fifth}}, go}, {{~"c", update}, stay}], #{
                    proposals => [{add, Fourth}]
                }},
            {"as many new members as there is room for", Two,
                [{{~"b", Add}, stay} || Add <- lists:droplast(Many)] ++
                    [{{~"b", lists:last(Many)}, go}],
                #{}}
        ]
    ].

sifted(Groups0, Marked, Opts) ->
    {Groups, Left} = marked(Groups0, Marked, []),
    {ok, #{commit := Commit, dropped := Dropped}, Staged} = fuin_group:commit(
        maps:get(~"a", Groups), Opts#{wire => public_message}
    ),
    ?assertEqual(lists:sort(Left), lists:sort(Dropped)),
    {ok, Mine} = fuin_group:merge(Staged),
    Others =
        #{
            Name => begin
                {ok, {commit, 0}, Next} = fuin_group:handle(Group, wire(Commit), handling(Opts)),
                Next
            end
         || Name := Group <- Groups, Name =/= ~"a"
        },
    agreed(Others#{~"a" => Mine}).

marked(Groups, [], Left) ->
    {Groups, Left};
marked(Groups, [{Sent, Mark} | Rest], Left) ->
    {Ref, Groups1} = told(Groups, Sent),
    case Mark of
        stay -> marked(Groups1, Rest, Left);
        go -> marked(Groups1, Rest, [Ref | Left])
    end.

%% A proposal reaches everyone, and this is the reference they know it by.
told(Groups, {forged, Message}) ->
    Heard = #{Name => fuin_group:handle(Group, Message, #{}) || Name := Group <- Groups},
    [Ref | _] = [Ref || _ := {ok, {proposal, _, Ref}, _} <- Heard],
    {Ref, #{Name => Next || Name := {ok, _, Next} <- Heard}};
told(Groups, {Who, Proposal}) ->
    {ok, Message, Mine} = fuin_group:propose(maps:get(Who, Groups), Proposal, #{
        wire => public_message
    }),
    {Ref, Others} = told(maps:remove(Who, Groups), {forged, wire(Message)}),
    {Ref, Others#{Who => Mine}}.

%% A resumption PSK comes from no epoch before the newest member joined, who
%% does not hold it. One that waits all the same is left out, and a commit
%% that names it is refused.
late_test() ->
    {Suite, Alone} = created(1, #{}),
    Two = #{~"b" := Before} = joined(Suite, Alone, ~"a", [~"b"], #{}),
    Three = #{~"a" := A, ~"b" := B} = joined(Suite, Two, ~"b", [~"c"], #{}),
    Nonce = crypto:strong_rand_bytes(fuin_suite:nh(Suite)),
    Early = {psk, {resumption, application, ~"group", 1, Nonce}},
    ?assertMatch({ok, _, _}, fuin_group:commit(Before, #{proposals => [{resumption, 1}]})),
    ?assertEqual(
        {error, psk},
        fuin_group:handle(
            A, forged(B, {commit, #{proposals => [{proposal, Early}], path => undefined}}), #{}
        )
    ),
    sifted(
        Three,
        [{{forged, forged(B, {proposal, Early})}, go}, {{~"c", {resumption, 2}}, stay}],
        #{}
    ),
    {Left, undefined} = committed(maps:remove(~"c", Three), ~"a", #{proposals => [{remove, 2}]}),
    {Back, undefined} = committed(Left, ~"b", #{proposals => [{resumption, 1}]}),
    ?assertEqual(4, fuin_group:epoch(maps:get(~"a", Back))).

%% A commit that removes a member may name a resumption PSK from before that
%% member came in: everyone who stays holds it. The newest of those who stay
%% still sets the bound, and a proposal on its own is held to all of them.
left_test() ->
    {Suite, Alone} = created(1, #{}),
    Two = joined(Suite, Alone, ~"a", [~"b"], #{}),
    Three = joined(Suite, Two, ~"b", [~"c"], #{}),
    Four = #{~"a" := A, ~"b" := B, ~"c" := C} = joined(Suite, Three, ~"c", [~"d"], #{}),
    Staying = maps:without([~"c", ~"d"], Four),
    Both = [{remove, 2}, {remove, 3}, {resumption, 1}],
    [
        ?assertEqual({error, psk}, fuin_group:commit(A, #{proposals => Proposals}))
     || Proposals <- [
            [{resumption, 1}],
            [{resumption, 2}],
            [{remove, 2}, {resumption, 1}],
            [{remove, 3}, {resumption, 1}],
            [{remove, 2}, {resumption, 2}]
        ]
    ],
    ?assertEqual({error, psk}, fuin_group:propose(A, {resumption, 1}, #{})),
    {ok, #{commit := Commit}, _} = fuin_group:commit(A, #{proposals => Both}),
    ?assertMatch({ok, {removed, 0}, _}, fuin_group:handle(C, wire(Commit), #{})),
    {Left, undefined} = committed(Staying, ~"a", #{proposals => Both}),
    ?assertEqual(4, fuin_group:epoch(maps:get(~"b", Left))),
    {Last, undefined} = committed(maps:remove(~"d", Four), ~"b", #{
        proposals => [{remove, 3}, {resumption, 2}]
    }),
    ?assertEqual(4, fuin_group:epoch(maps:get(~"c", Last))),
    Nonce = crypto:strong_rand_bytes(fuin_suite:nh(Suite)),
    Early = {forged, forged(B, {proposal, {psk, {resumption, application, ~"group", 1, Nonce}}})},
    sifted(Staying, [{Early, stay}], #{proposals => [{remove, 2}, {remove, 3}]}),
    sifted(Staying, [{Early, go}], #{proposals => [{remove, 3}]}),
    sifted(Staying, [{{~"b", {remove, 2}}, stay}, {{~"b", {remove, 3}}, stay}, {Early, stay}], #{}),
    sifted(Staying, [{{~"b", {remove, 3}}, stay}, {Early, stay}], #{proposals => [{remove, 2}]}),
    sifted(Staying, [{{~"b", {remove, 3}}, stay}, {Early, go}], #{}),
    {_, #{~"a" := Told}} = told(Staying, {~"b", {remove, 3}}),
    ?assertEqual({error, psk}, fuin_group:commit(Told, #{proposals => [{resumption, 2}]})).

%% One who commits a resumption PSK from before a member who stays is refused
%% by every member who stays, whether or not that member holds it. The one
%% who commits here has lost count of who came in when.
strayed_test() ->
    {Suite, Alone} = created(1, #{}),
    Two = joined(Suite, Alone, ~"a", [~"b"], #{}),
    Three = joined(Suite, Two, ~"b", [~"c"], #{}),
    #{~"a" := A, ~"b" := B, ~"c" := C, ~"d" := D} = joined(Suite, Three, ~"c", [~"d"], #{}),
    Lost = (groups_inside(B))#{arrived := #{}},
    {ok, #{commit := Commit}, _} = fuin_group:commit(Lost, #{
        proposals => [{remove, 3}, {resumption, 1}], wire => public_message
    }),
    ?assertEqual({error, psk}, fuin_group:handle(A, wire(Commit), #{})),
    ?assertEqual({error, psk}, fuin_group:handle(C, wire(Commit), #{})),
    ?assertMatch({ok, {removed, 1}, _}, fuin_group:handle(D, wire(Commit), #{})).

%% A member who takes the leaf of one who left came in when it did, not when
%% the one before it did.
refilled_test() ->
    {Suite, Alone} = created(1, #{}),
    Two = joined(Suite, Alone, ~"a", [~"b"], #{}),
    Three = joined(Suite, Two, ~"b", [~"c"], #{}),
    Four = joined(Suite, Three, ~"c", [~"d"], #{}),
    {Left, undefined} = committed(maps:remove(~"d", Four), ~"a", #{proposals => [{remove, 3}]}),
    #{~"a" := A} = joined(Suite, Left, ~"a", [~"e"], #{}),
    ?assertEqual(5, fuin_group:epoch(A)),
    ?assertEqual(
        {error, psk}, fuin_group:commit(A, #{proposals => [{remove, 2}, {resumption, 3}]})
    ),
    ?assertMatch(
        {ok, _, _}, fuin_group:commit(A, #{proposals => [{remove, 3}, {resumption, 3}]})
    ).

%% A new member holds no resumption PSK, so a commit made here does not both
%% add a member and name one: the new member wins, unless the one who commits
%% names the PSK itself.
grown_test_() ->
    {Suite, Alone} = created(1, #{}),
    Three = joined(Suite, Alone, ~"a", [~"b", ~"c"], #{}),
    {Fourth, _} = member(Suite, ~"d"),
    {Fifth, _} = member(Suite, ~"e"),
    Known = #{psks => #{~"id" => ~"a pre-shared key"}},
    [
        {Title, ?_test(sifted(Three, Marked, Opts))}
     || {Title, Marked, Opts} <- [
            {"a member who waits", [{{~"b", {resumption, 1}}, go}, {{~"c", {add, Fourth}}, stay}],
                #{}},
            {"a member the one who commits adds",
                [{{~"b", {resumption, 1}}, go}, {{~"c", {psk, ~"id"}}, stay}], Known#{
                    proposals => [{add, Fourth}]
                }},
            {"a PSK the one who commits names",
                [{{~"b", {add, Fourth}}, go}, {{~"c", {add, Fifth}}, go}, {{~"c", update}, stay}],
                #{proposals => [{resumption, 1}]}},
            {"no new member", [{{~"b", {resumption, 1}}, stay}, {{~"c", {psk, ~"id"}}, stay}],
                Known}
        ]
    ].

%% A member drops the private key of a node that a Remove blanks and the path
%% of the commit does not fill again.
blanked_test() ->
    {Suite, Alone} = created(1, #{}),
    Four = joined(Suite, Alone, ~"a", [~"b", ~"c", ~"d"], #{}),
    {Pathed, undefined} = committed(Four, ~"c", #{path => true}),
    ?assert(is_map_key(5, maps:get(keys, groups_inside(maps:get(~"d", Pathed))))),
    {ok, #{commit := Commit}, _} = fuin_group:commit(maps:get(~"a", Pathed), #{
        proposals => [{remove, 2}]
    }),
    {ok, {commit, 0}, D} = fuin_group:handle(maps:get(~"d", Pathed), wire(Commit), #{}),
    ?assertNot(is_map_key(5, maps:get(keys, groups_inside(D)))),
    keyed(D).

%% What a member passes to take the commit that `enter/4` made with these
%% options.
-spec taking(fuin_group:enter_options()) -> fuin_group:handle_options().
taking(Opts) ->
    External =
        case [Leaf || {remove, Leaf} <- maps:get(proposals, Opts, [])] of
            [] -> join;
            [Leaf] -> {replace, Leaf}
        end,
    (maps:with([psks], Opts))#{external => External}.

%% `Name` comes in by a commit of its own, from the GroupInfo `Who` gives
%% out, and everyone it does not replace takes the commit.
came(Suite, Groups, Who, Name, Opts) ->
    {KeyPackage, Private} = member(Suite, Name),
    {group_info, GroupInfo} = wire(fuin_group:group_info(maps:get(Who, Groups), #{})),
    {ok, Commit, Mine} = fuin_group:enter(GroupInfo, KeyPackage, Private, Opts),
    Leaf = fuin_group:me(Mine),
    Replaced =
        case [Index || {remove, Index} <- maps:get(proposals, Opts, [])] of
            [] -> undefined;
            [Index] -> Index
        end,
    Others =
        #{
            Other => begin
                {ok, {entered, Leaf, Replaced}, Next} = fuin_group:handle(
                    Group, wire(Commit), taking(Opts)
                ),
                Next
            end
         || Other := Group <- Groups, fuin_group:me(Group) =/= Replaced
        },
    agreed(Others#{Name => Mine}),
    {Others#{Name => Mine}, Commit}.

%% Someone comes in from outside, talks, commits, and is followed. A member
%% comes in again in place of the leaf it had. For every suite.
outside_test_() ->
    [
        {timeout, 120, {integer_to_list(Id), ?_test(outside(Id))}}
     || Id <- lists:seq(1, 7)
    ].

outside(Id) ->
    {Suite, Alone} = created(Id, #{}),
    Three = joined(Suite, Alone, ~"a", [~"b", ~"c"], #{}),
    {Four, _} = came(Suite, Three, ~"b", ~"d", #{}),
    ?assertEqual(3, fuin_group:me(maps:get(~"d", Four))),
    ?assertEqual(2, fuin_group:epoch(maps:get(~"a", Four))),
    {Moved, undefined} = committed(chatted(Four), ~"d", #{}),
    {Kept, undefined} = committed(chatted(Moved), ~"a", #{}),
    Lost = maps:get(~"b", Kept),
    {Back, Commit} = came(Suite, Kept, ~"c", ~"b", #{proposals => [{remove, 1}]}),
    ?assertEqual(1, fuin_group:me(maps:get(~"b", Back))),
    ?assertEqual(
        {ok, {removed, 1}, Lost},
        fuin_group:handle(Lost, wire(Commit), #{external => {replace, 1}})
    ),
    ?assertEqual(
        [{0, ~"a"}, {1, ~"b"}, {2, ~"c"}, {3, ~"d"}],
        [
            {Leaf, Name}
         || {Leaf, #{credential := {basic, Name}}} <- fuin_group:members(maps:get(~"a", Back))
        ]
    ),
    {Last, undefined} = committed(chatted(Back), ~"b", #{}),
    chatted(Last).

%% The tree grows for the one who comes in when no leaf is blank, and a
%% blank leaf is taken before the tree grows.
seat_test() ->
    {Suite, Alone} = created(1, #{}),
    {Two, _} = came(Suite, Alone, ~"a", ~"b", #{}),
    {Three, _} = came(Suite, Two, ~"b", ~"c", #{}),
    ?assertEqual(2, fuin_group:me(maps:get(~"c", Three))),
    ?assertEqual(5, length(fuin_group:tree(maps:get(~"a", Three)))),
    {Four, _} = came(Suite, Three, ~"c", ~"d", #{}),
    {Five, _} = came(Suite, Four, ~"a", ~"e", #{}),
    ?assertEqual(4, fuin_group:me(maps:get(~"e", Five))),
    {Less, undefined} = committed(maps:remove(~"b", Five), ~"a", #{proposals => [{remove, 1}]}),
    {Filled, _} = came(Suite, Less, ~"e", ~"f", #{}),
    ?assertEqual(1, fuin_group:me(maps:get(~"f", Filled))),
    chatted(Filled).

%% The only member there is comes in again in place of itself.
alone_test() ->
    {Suite, #{~"a" := Old} = Alone} = created(1, #{}),
    {#{~"a" := New}, Commit} = came(Suite, Alone, ~"a", ~"a", #{proposals => [{remove, 0}]}),
    ?assertEqual(
        {ok, {removed, 0}, Old}, fuin_group:handle(Old, wire(Commit), #{external => {replace, 0}})
    ),
    ?assertEqual(1, fuin_group:epoch(New)),
    ?assertEqual([0], [Leaf || {Leaf, _} <- fuin_group:members(New)]),
    ?assertNotEqual(fuin_group:authenticator(Old), fuin_group:authenticator(New)),
    {Two, _} = came(Suite, #{~"a" => New}, ~"a", ~"b", #{}),
    chatted(Two).

%% A PSK goes along, and the tree may travel beside the GroupInfo.
carried_test() ->
    Known = #{~"id" => ~"a pre-shared key"},
    {Suite, Alone} = created(1, #{}),
    #{~"a" := A} = Two = joined(Suite, Alone, ~"a", [~"b"], #{}),
    {Three, _} = came(Suite, Two, ~"a", ~"c", #{proposals => [{psk, ~"id"}], psks => Known}),
    chatted(Three),
    {KeyPackage, Private} = member(Suite, ~"d"),
    {group_info, Bare} = wire(fuin_group:group_info(A, #{ratchet_tree => false})),
    {group_info, Full} = wire(fuin_group:group_info(A, #{})),
    ?assertEqual([4], [Type || {Type, _} <- maps:get(extensions, Bare)]),
    ?assertEqual([2, 4], [Type || {Type, _} <- maps:get(extensions, Full)]),
    ?assertEqual({error, no_tree}, fuin_group:enter(Bare, KeyPackage, Private, #{})),
    {ok, Commit, D} = fuin_group:enter(Bare, KeyPackage, Private, #{tree => fuin_group:tree(A)}),
    {ok, {entered, 2, undefined}, Next} = fuin_group:handle(A, wire(Commit), taking(#{})),
    agreed(#{~"a" => Next, ~"d" => D}),
    ?assertEqual(
        {error, psk},
        fuin_group:enter(Full, KeyPackage, Private, #{proposals => [{psk, ~"id"}]})
    ),
    {ok, Named, _} = fuin_group:enter(Full, KeyPackage, Private, #{
        proposals => [{psk, ~"id"}], psks => Known
    }),
    ?assertEqual({error, psk}, fuin_group:handle(A, wire(Named), taking(#{}))),
    ?assertMatch(
        {ok, {entered, 2, undefined}, _},
        fuin_group:handle(A, wire(Named), taking(#{psks => Known}))
    ).

%% What a GroupInfo and a key package must be for `enter/4` to go on.
enter_test_() ->
    {Suite, Alone} = created(1, #{}),
    #{~"a" := A, ~"b" := B} = joined(Suite, Alone, ~"a", [~"b"], #{}),
    #{signature_key := SignatureKey} = groups_inside(A),
    {group_info, GroupInfo} = wire(fuin_group:group_info(A, #{})),
    #{extensions := [Tree, Pub], group_context := Context} = GroupInfo,
    Signed = fun(Change) ->
        fuin_welcome:sign(Suite, SignatureKey, maps:merge(GroupInfo, Change))
    end,
    {KeyPackage, Private} = member(Suite, ~"c"),
    {ok, Other} = fuin_suite:find(3),
    {Foreign, ForeignPrivate} = member(Other, ~"c"),
    {Same, SamePrivate} = fuin_key_package:new(
        Suite,
        {maps:get(signature_key, maps:get(leaf_node, KeyPackage)), maps:get(signature, Private)},
        ~"again",
        {0, 1 bsl 40}
    ),
    {ok, Commit, _} = fuin_group:enter(GroupInfo, KeyPackage, Private, #{}),
    {ok, {entered, 2, undefined}, Grown} = fuin_group:handle(A, wire(Commit), taking(#{})),
    {group_info, Later} = wire(fuin_group:group_info(Grown, #{})),
    #{secrets := Secrets} = Inside = groups_inside(A),
    Before = Inside#{secrets := maps:remove(external, Secrets)},
    {ok, Update, _} = fuin_group:propose(B, update, #{wire => public_message}),
    Unknown = KeyPackage#{cipher_suite := 99},
    Enter = fun(Info, Opts) -> fuin_group:enter(Info, KeyPackage, Private, Opts) end,
    [
        ?_assertEqual({error, external_pub}, Enter(Signed(#{extensions => [Tree]}), #{})),
        ?_assertEqual(
            {error, external_pub}, Enter(Signed(#{extensions => [Tree, {4, ~"short"}]}), #{})
        ),
        ?_assertEqual(
            {error, external_pub},
            Enter(Signed(#{extensions => [Tree, {4, <<2, 0, 0>>}]}), #{})
        ),
        ?_assertEqual({error, signature}, Enter(GroupInfo#{extensions := [Pub, Tree]}, #{})),
        ?_assertEqual({error, signature}, Enter(GroupInfo#{signer := 1}, #{})),
        ?_assertEqual({error, signer}, Enter(GroupInfo#{signer := 7}, #{})),
        ?_assertEqual(
            {error, tree_hash},
            Enter(Signed(#{group_context => Context#{tree_hash := ~"other"}}), #{})
        ),
        ?_assertEqual(
            {error, extensions},
            Enter(Signed(#{group_context => Context#{extensions := [{16#F000, <<>>}]}}), #{})
        ),
        ?_assertEqual(
            {error, cipher_suite}, fuin_group:enter(GroupInfo, Foreign, ForeignPrivate, #{})
        ),
        ?_assertEqual(
            {error, not_for_me},
            fuin_group:enter(GroupInfo, KeyPackage, Private#{signature := SignatureKey}, #{})
        ),
        ?_assertEqual({error, proposals}, Enter(GroupInfo, #{proposals => [{remove, 5}]})),
        ?_assertEqual({error, too_large}, Enter(GroupInfo, #{max_leaves => 2})),
        ?_assertEqual(
            {error, too_many}, Enter(GroupInfo, #{max_proposals => 1, proposals => [{remove, 1}]})
        ),
        ?_assertMatch({ok, _, _}, Enter(GroupInfo, #{max_leaves => 2, proposals => [{remove, 1}]})),
        ?_assertEqual({error, duplicate_key}, fuin_group:enter(Later, Same, SamePrivate, #{})),
        ?_assertMatch(
            {ok, _, _}, fuin_group:enter(Later, Same, SamePrivate, #{proposals => [{remove, 2}]})
        ),
        ?_assertEqual(
            {error, proposals},
            Enter(GroupInfo, #{
                proposals => [{psk, ~"id"}, {psk, ~"id"}], psks => #{~"id" => ~"key"}
            })
        ),
        ?_assertEqual(
            {error, epoch},
            Enter(Signed(#{group_context => Context#{epoch := 16#FFFFFFFFFFFFFFFF}}), #{})
        ),
        ?_assertEqual({error, cipher_suite}, fuin_group:enter(GroupInfo, Unknown, Private, #{})),
        ?_assertError(badarg, Enter(GroupInfo, #{proposals => [{remove, 0}, {remove, 1}]})),
        ?_assertError(badarg, Enter(GroupInfo, #{proposals => [{resumption, 1}]})),
        ?_assertError(badarg, Enter(GroupInfo, #{now => 1})),
        ?_assertError(badarg, apply(fuin_group, group_info, [A, #{tree => true}])),
        ?_assertError(badarg, apply(fuin_group, group_info, [not_a_group, #{}])),
        ?_assertError(badarg, apply(fuin_group, group_info, [Before, #{}])),
        ?_assertEqual(
            {error, unsupported},
            apply(fuin_group, handle, [Before, wire(Commit), taking(#{})])
        ),
        [
            ?_assertError(badarg, apply(fuin_group, handle, [A, Each, #{external => Wrong}]))
         || Each <- [wire(Commit), wire(Update)], Wrong <- [true, yes, {replace, -1}, {replace, a}]
        ],
        ?_assertEqual(
            {error, unsupported}, fuin_group:handle(A, wire(Commit), #{external => {replace, 1}})
        ),
        ?_assertEqual({error, unsupported}, fuin_group:handle(A, wire(Commit), #{})),
        ?_assertEqual(
            {error, unsupported}, fuin_group:handle(A, wire(Commit), #{external => false})
        ),
        ?_assertEqual({error, epoch}, fuin_group:handle(Grown, wire(Commit), taking(#{}))),
        ?_assertMatch(
            {ok, {entered, 2, undefined}, _}, fuin_group:handle(B, wire(Commit), taking(#{}))
        )
    ].

%% A commit from outside, signed again by whoever made it after a change.
altered(Joiner, {public_message, #{content := Content, auth := Auth}}, Context, Change) ->
    #{suite := Suite, signature_key := SignatureKey} = groups_inside(Joiner),
    #{content := {commit, Commit}} = Content,
    Changed = maps:merge(
        Content#{content := {commit, maps:merge(Commit, maps:get(commit, Change, #{}))}},
        maps:remove(commit, Change)
    ),
    #{auth := Fresh} =
        Signed = fuin_framing:sign(Suite, SignatureKey, public_message, Changed, Context),
    Tagged = Signed#{auth := Fresh#{confirmation_tag := maps:get(confirmation_tag, Auth)}},
    wire({public_message, fuin_framing:public(Suite, <<>>, Tagged, Context)}).

%% What a member makes of a commit from outside: one it takes, one that
%% replaces a leaf the caller did not name, and ones whoever came in changed
%% and signed again, which hold what such a commit may not.
admitted_test_() ->
    {Suite, Alone} = created(1, #{}),
    #{~"a" := A, ~"b" := B} = Three = joined(Suite, Alone, ~"a", [~"b", ~"c"], #{}),
    #{context := Context} = groups_inside(A),
    {KeyPackage, Private} = member(Suite, ~"d"),
    {group_info, GroupInfo} = wire(fuin_group:group_info(A, #{})),
    {ok, {public_message, Sent} = Commit, D} = fuin_group:enter(
        GroupInfo, KeyPackage, Private, #{}
    ),
    #{content := #{content := {commit, #{proposals := [Init], path := #{} = Path}}} = Content} =
        Sent,
    {ok, Taking, _} = fuin_group:enter(GroupInfo, KeyPackage, Private, #{
        proposals => [{remove, 0}]
    }),
    #{leaf_node := Leaf} = Path,
    {ok, Update, _} = fuin_group:propose(B, update, #{wire => public_message}),
    {ok, {proposal, 1, Ref}, Waiting} = fuin_group:handle(A, wire(Update), #{}),
    {ok, _, Staged} = fuin_group:commit(A, #{}),
    {ok, {entered, 3, undefined}, Dropped} = fuin_group:handle(Staged, wire(Commit), taking(#{})),
    Nonce = crypto:strong_rand_bytes(32),
    [_, _, _, _, {leaf, Held} | _] = fuin_group:tree(A),
    Handle = fun(Group, Change) ->
        fuin_group:handle(Group, altered(D, Commit, Context, Change), taking(#{}))
    end,
    Swap = fun(Replaced, Change) ->
        fuin_group:handle(A, altered(D, Commit, Context, Change), #{
            external => {replace, Replaced}
        })
    end,
    Swapped = #{external => {replace, 0}},
    Proposals = fun(List) -> #{commit => #{proposals => [{proposal, Each} || Each <- List]}} end,
    Add = {add, KeyPackage},
    {proposal, Way} = Init,
    [
        ?_assertMatch(
            {ok, {entered, 3, undefined}, _}, fuin_group:handle(A, wire(Commit), taking(#{}))
        ),
        ?_assertMatch(
            {ok, {entered, 3, undefined}, _}, fuin_group:handle(Waiting, wire(Commit), taking(#{}))
        ),
        ?_assertEqual({error, nothing}, fuin_group:merge(Dropped)),
        ?_assertMatch({ok, {entered, 3, undefined}, _}, Handle(A, #{})),
        ?_assertEqual({error, confirmation_tag}, Handle(A, #{authenticated_data => ~"other"})),
        ?_assertEqual({error, signature}, Swap(2, Proposals([Way, {remove, 2}]))),
        ?_assertEqual({error, unsupported}, Handle(A, Proposals([Way, {remove, 2}]))),
        ?_assertEqual({error, unsupported}, Swap(1, Proposals([Way, {remove, 2}]))),
        ?_assertEqual({error, unsupported}, Swap(2, #{})),
        ?_assertEqual({ok, {removed, 0}, A}, fuin_group:handle(A, wire(Taking), Swapped)),
        ?_assertMatch({ok, {entered, 0, 0}, _}, fuin_group:handle(B, wire(Taking), Swapped)),
        ?_assertEqual({error, unsupported}, fuin_group:handle(A, wire(Taking), taking(#{}))),
        ?_assertEqual(
            {error, unsupported}, fuin_group:handle(B, wire(Taking), #{external => {replace, 1}})
        ),
        ?_assertEqual({ok, Leaf, undefined}, fuin_group:entering(wire(Commit))),
        ?_assertMatch({ok, #{credential := {basic, ~"d"}}, 0}, fuin_group:entering(wire(Taking))),
        ?_assertEqual({error, sender}, fuin_group:entering(wire(Update))),
        ?_assertEqual(
            {error, path},
            fuin_group:entering(altered(D, Commit, Context, #{commit => #{path => undefined}}))
        ),
        ?_assertEqual(
            {error, proposals},
            fuin_group:entering(altered(D, Commit, Context, Proposals([Way, Way])))
        ),
        ?_assertEqual(
            {error, duplicate_key},
            Swap(2, #{
                commit => #{
                    proposals => [Init, {proposal, {remove, 2}}],
                    path => Path#{
                        leaf_node := Leaf#{encryption_key := maps:get(encryption_key, Held)}
                    }
                }
            })
        ),
        ?_assertEqual({error, proposals}, Handle(A, Proposals([]))),
        ?_assertEqual({error, proposals}, Handle(A, Proposals([{remove, 1}]))),
        ?_assertEqual({error, proposals}, Handle(A, Proposals([Way, Way]))),
        ?_assertEqual({error, proposals}, Handle(A, Proposals([Way, {remove, 1}, {remove, 2}]))),
        ?_assertEqual({error, proposals}, Swap(9, Proposals([Way, {remove, 9}]))),
        ?_assertEqual({error, proposals}, Handle(A, Proposals([Way, Add]))),
        ?_assertEqual(
            {error, proposals}, Handle(A, Proposals([Way, {group_context_extensions, []}]))
        ),
        ?_assertEqual(
            {error, proposals},
            Handle(
                A,
                Proposals([Way, {psk, {external, ~"id", Nonce}}, {psk, {external, ~"id", Nonce}}])
            )
        ),
        ?_assertEqual({error, psk}, Handle(A, Proposals([Way, {psk, {external, ~"id", Nonce}}]))),
        ?_assertEqual(
            {error, proposals},
            Handle(Waiting, #{commit => #{proposals => [Init, {reference, Ref}]}})
        ),
        ?_assertEqual({error, invalid_key}, Handle(A, Proposals([{external_init, ~"short"}]))),
        ?_assertEqual({error, path}, Handle(A, #{commit => #{path => undefined}})),
        ?_assertEqual({error, path}, Handle(A, #{commit => #{path => Path#{nodes := []}}})),
        ?_assertEqual(
            {error, signature},
            Handle(A, #{commit => #{path => Path#{leaf_node := Leaf#{credential := {basic, ~"e"}}}}})
        ),
        ?_assertEqual(
            {error, duplicate_key},
            fuin_group:handle(
                A,
                altered(maps:get(~"c", Three), Commit, Context, #{
                    commit => #{
                        path => Path#{
                            leaf_node := Leaf#{signature_key := maps:get(signature_key, Held)}
                        }
                    }
                }),
                taking(#{})
            )
        ),
        ?_assertEqual(
            {error, epoch},
            fuin_group:handle(
                A, {public_message, Sent#{content := Content#{epoch := 7}}}, taking(#{})
            )
        ),
        ?_assertEqual(
            {error, sender},
            fuin_group:handle(
                A,
                {public_message, Sent#{content := Content#{sender := new_member_proposal}}},
                taking(#{})
            )
        ),
        ?_assertEqual(
            {error, membership_tag},
            fuin_group:handle(A, {public_message, Sent#{membership_tag := ~"tag"}}, taking(#{}))
        ),
        ?_assertEqual(
            {error, signature},
            fuin_group:handle(
                A,
                {public_message, Sent#{
                    content := (maps:get(content, Sent))#{authenticated_data := ~"x"}
                }},
                taking(#{})
            )
        )
    ].

%% Someone who came in from outside is the newest member: a resumption PSK
%% from before is one it does not hold.
newcomer_test() ->
    {Suite, Alone} = created(1, #{}),
    Two = joined(Suite, Alone, ~"a", [~"b"], #{}),
    {#{~"a" := A, ~"c" := C} = Three, _} = came(Suite, Two, ~"b", ~"c", #{}),
    ?assertEqual({error, psk}, fuin_group:propose(A, {resumption, 1}, #{})),
    ?assertEqual({error, psk}, fuin_group:propose(C, {resumption, 1}, #{})),
    ?assertMatch({ok, _, _}, fuin_group:propose(A, {resumption, 2}, #{})),
    {Next, undefined} = committed(Three, ~"c", #{proposals => [{resumption, 2}]}),
    {Out, undefined} = committed(maps:remove(~"c", Next), ~"a", #{
        proposals => [{remove, 2}, {resumption, 1}]
    }),
    chatted(Out).

%% A member an external commit replaces is told so before the PSKs are looked
%% up, and only once the leaf of the path has been checked.
replaced_test() ->
    Known = #{~"id" => ~"a pre-shared key"},
    {Suite, Alone} = created(1, #{}),
    #{~"a" := A, ~"b" := B} = joined(Suite, Alone, ~"a", [~"b"], #{}),
    #{context := Context} = groups_inside(A),
    {KeyPackage, Private} = member(Suite, ~"c"),
    {group_info, GroupInfo} = wire(fuin_group:group_info(A, #{})),
    Opts = #{proposals => [{remove, 0}, {psk, ~"id"}], psks => Known},
    {ok, Commit, C} = fuin_group:enter(GroupInfo, KeyPackage, Private, Opts),
    Swapped = #{external => {replace, 0}},
    ?assertEqual({ok, {removed, 0}, A}, fuin_group:handle(A, wire(Commit), Swapped)),
    {public_message, #{content := #{content := {commit, #{path := #{} = Path}}}}} = Commit,
    #{leaf_node := Leaf} = Path,
    Forged = altered(C, Commit, Context, #{
        commit => #{path => Path#{leaf_node := Leaf#{credential := {basic, ~"e"}}}}
    }),
    ?assertEqual({error, signature}, fuin_group:handle(A, Forged, Swapped)),
    ?assertEqual({error, psk}, fuin_group:handle(B, wire(Commit), Swapped)),
    ?assertMatch({ok, {entered, 0, 0}, _}, fuin_group:handle(B, wire(Commit), taking(Opts))).

%% A commit from outside holds no more proposals than the member allows.
bounded_test() ->
    Known = #{~"x" => ~"one", ~"y" => ~"two"},
    {Suite, #{~"a" := A}} = created(1, #{max_proposals => 2}),
    {KeyPackage, Private} = member(Suite, ~"b"),
    {group_info, GroupInfo} = wire(fuin_group:group_info(A, #{})),
    Opts = #{proposals => [{psk, ~"x"}, {psk, ~"y"}], psks => Known},
    {ok, Commit, _} = fuin_group:enter(GroupInfo, KeyPackage, Private, Opts),
    ?assertEqual({error, too_many}, fuin_group:handle(A, wire(Commit), taking(Opts))).

%% The tree a GroupInfo carries is checked leaf by leaf, not only by its hash.
validated_test() ->
    {Suite, Alone} = created(1, #{}),
    #{~"a" := A} = joined(Suite, Alone, ~"a", [~"b"], #{}),
    #{signature_key := SignatureKey} = groups_inside(A),
    {group_info, GroupInfo} = wire(fuin_group:group_info(A, #{})),
    #{extensions := [_, Pub], group_context := Context} = GroupInfo,
    [First, Parent, {leaf, B}] = fuin_group:tree(A),
    Nodes = [First, Parent, {leaf, B#{credential := {basic, ~"z"}}}],
    {ok, Tree} = fuin_tree:from_nodes(Nodes, 8),
    Forged = fuin_welcome:sign(Suite, SignatureKey, GroupInfo#{
        group_context := Context#{tree_hash := fuin_tree:hash(Suite, Tree)},
        extensions := [{2, fuin_encode:ratchet_tree(Nodes)}, Pub]
    }),
    {KeyPackage, Private} = member(Suite, ~"c"),
    ?assertEqual({error, signature}, fuin_group:enter(Forged, KeyPackage, Private, #{})).

%% What the group asks of its members is asked of those the GroupInfo names
%% and of the one who comes in, each on its own.
capable_test() ->
    {Suite, #{~"a" := A}} = created(1, #{}),
    #{signature_key := SignatureKey} = groups_inside(A),
    {group_info, GroupInfo} = wire(fuin_group:group_info(A, #{})),
    #{group_context := Context} = GroupInfo,
    Asking = fuin_welcome:sign(Suite, SignatureKey, GroupInfo#{
        group_context := Context#{extensions := [asked()]}
    }),
    {Able, AblePrivate} = able(Suite, ~"b"),
    ?assertEqual({error, capabilities}, fuin_group:enter(Asking, Able, AblePrivate, #{})),
    {First, FirstPrivate} = able(Suite, ~"a"),
    {ok, Group} = fuin_group:create(Suite, ~"group", First, FirstPrivate, #{}),
    {#{~"a" := Strict}, undefined} = committed(#{~"a" => Group}, ~"a", #{
        proposals => [{extensions, [asked()]}]
    }),
    {group_info, Asked} = wire(fuin_group:group_info(Strict, #{})),
    {Plain, PlainPrivate} = member(Suite, ~"c"),
    ?assertEqual({error, capabilities}, fuin_group:enter(Asked, Plain, PlainPrivate, #{})),
    {ok, Commit, _} = fuin_group:enter(Asked, Able, AblePrivate, #{}),
    ?assertMatch({ok, {entered, 1, undefined}, _}, fuin_group:handle(Strict, Commit, taking(#{}))).

%% The leaf of a path may bring its sender a new signature key, and not one
%% another member has, even when it is signed with that member's key.
taken_key_test() ->
    {Suite, Alone} = created(1, #{}),
    #{~"a" := A, ~"b" := B, ~"c" := C} = joined(Suite, Alone, ~"a", [~"b", ~"c"], #{}),
    #{signature_key := Private} = groups_inside(A),
    [{0, #{signature_key := Public}}, {1, Template} | _] = fuin_group:members(A),
    #{tree := Tree, keys := Keys, context := #{epoch := Epoch} = Context} = groups_inside(B),
    Next = Context#{epoch := Epoch + 1, tree_hash := <<>>},
    {Fresh, FreshPrivate} = fuin_suite:key_pair(Suite),
    Sent = fun(Key, Signer) ->
        #{path := Path} = fuin_treekem:encap(
            Suite, Tree, Keys, 1, Template#{signature_key := Key}, Signer, Next, []
        ),
        forged(B, {commit, #{proposals => [], path => Path}})
    end,
    ?assertEqual({error, confirmation_tag}, fuin_group:handle(C, Sent(Fresh, FreshPrivate), #{})),
    ?assertEqual({error, duplicate_key}, fuin_group:handle(C, Sent(Public, Private), #{})),
    ?assertEqual({error, duplicate_key}, fuin_group:handle(A, Sent(Public, Private), #{})).

%% The keys are held against the tree the proposals of the commit leave: the
%% key of a member it removes is free for the path, and the key of one it
%% adds is not.
freed_key_test() ->
    {Suite, Alone} = created(1, #{}),
    #{~"a" := A, ~"b" := B, ~"c" := C} = joined(Suite, Alone, ~"a", [~"b", ~"c"], #{}),
    #{signature_key := Private} = groups_inside(A),
    [{0, #{signature_key := Public}}, {1, Template} | _] = fuin_group:members(A),
    #{tree := Tree, keys := Keys, context := #{epoch := Epoch} = Context} = groups_inside(B),
    Next = Context#{epoch := Epoch + 1, tree_hash := <<>>},
    #{path := Freed} = fuin_treekem:encap(
        Suite,
        fuin_tree:remove(Tree, 0),
        Keys,
        1,
        Template#{signature_key := Public},
        Private,
        Next,
        []
    ),
    Removal = forged(B, {commit, #{proposals => [{proposal, {remove, 0}}], path => Freed}}),
    ?assertEqual({error, confirmation_tag}, fuin_group:handle(C, Removal, #{})),
    ?assertEqual({ok, {removed, 1}, A}, fuin_group:handle(A, Removal, #{})),
    {#{leaf_node := #{signature_key := NewPublic} = New} = KeyPackage, #{signature := NewPrivate}} =
        member(Suite, ~"d"),
    {Index, Grown} = fuin_tree:add(Tree, New, 0),
    #{path := Shared} = fuin_treekem:encap(
        Suite, Grown, Keys, 1, Template#{signature_key := NewPublic}, NewPrivate, Next, [Index]
    ),
    Addition = forged(B, {commit, #{proposals => [{proposal, {add, KeyPackage}}], path => Shared}}),
    ?assertEqual({error, duplicate_key}, fuin_group:handle(C, Addition, #{})).

%% A member with a certificate chain for a credential, who lists the
%% credential types given. The library opens no certificate, so any bytes do.
certified(Suite, Name, Kinds) ->
    fuin_key_package:new(
        Suite,
        fuin_suite:key_pair(Suite),
        {x509, [<<"certificate of ", Name/binary>>, ~"its issuer"]},
        {0, 1 bsl 40},
        #{credentials => Kinds}
    ).

%% A member with a basic credential who can judge a certificate too.
versed(Suite, Name) ->
    fuin_key_package:new(Suite, fuin_suite:key_pair(Suite), {basic, Name}, {0, 1 bsl 40}, #{
        credentials => [basic, x509]
    }).

%% A group whose members all have X.509 credentials: they join, talk, commit,
%% update, and one comes in from outside. For every suite.
certified_test_() ->
    [
        {timeout, 120, {integer_to_list(Id), ?_test(chained(Id))}}
     || Id <- lists:seq(1, 7)
    ].

chained(Id) ->
    {ok, Suite} = fuin_suite:find(Id),
    {First, FirstPrivate} = certified(Suite, ~"a", [x509]),
    {ok, Group} = fuin_group:create(Suite, ~"group", First, FirstPrivate, #{}),
    Three = welcomed(
        #{~"a" => Group},
        ~"a",
        [{Name, certified(Suite, Name, [x509])} || Name <- [~"b", ~"c"]],
        #{}
    ),
    ?assertEqual(
        [
            {0, {x509, [~"certificate of a", ~"its issuer"]}},
            {1, {x509, [~"certificate of b", ~"its issuer"]}},
            {2, {x509, [~"certificate of c", ~"its issuer"]}}
        ],
        [
            {Leaf, Credential}
         || {Leaf, #{credential := Credential}} <- fuin_group:members(maps:get(~"c", Three))
        ]
    ),
    {Moved, undefined} = committed(chatted(Three), ~"b", #{}),
    {Renewed, undefined} = committed(proposed_by(Moved, ~"c", update, #{}), ~"a", #{}),
    {KeyPackage, Private} = certified(Suite, ~"d", [x509]),
    {group_info, GroupInfo} = wire(fuin_group:group_info(maps:get(~"b", Renewed), #{})),
    {ok, Commit, D} = fuin_group:enter(GroupInfo, KeyPackage, Private, #{}),
    ?assertMatch(
        {ok, #{credential := {x509, [~"certificate of d", _]}}, undefined},
        fuin_group:entering(wire(Commit))
    ),
    Four =
        #{
            Name => begin
                {ok, {entered, 3, undefined}, Next} = fuin_group:handle(
                    Each, wire(Commit), taking(#{})
                ),
                Next
            end
         || Name := Each <- Renewed
        },
    agreed(Four#{~"d" => D}),
    chatted(Four#{~"d" => D}).

%% Basic and X.509 credentials in one group, whose members all list both. No
%% one comes in who does not list a type that is in use, or whose own type a
%% member does not list.
mixed_test() ->
    {ok, Suite} = fuin_suite:find(1),
    {First, FirstPrivate} = versed(Suite, ~"a"),
    {ok, Group} = fuin_group:create(Suite, ~"group", First, FirstPrivate, #{}),
    #{~"a" := A, ~"b" := B} =
        Two = welcomed(
            #{~"a" => Group}, ~"a", [{~"b", certified(Suite, ~"b", [basic, x509])}], #{}
        ),
    chatted(Two),
    {Plain, PlainPrivate} = member(Suite, ~"c"),
    {Narrow, _} = certified(Suite, ~"d", [x509]),
    Sent = fun(KeyPackage) ->
        forged(A, {commit, #{proposals => [{proposal, {add, KeyPackage}}], path => undefined}})
    end,
    [
        begin
            ?assertEqual(
                {error, credential}, fuin_group:commit(A, #{proposals => [{add, KeyPackage}]})
            ),
            ?assertEqual({error, credential}, fuin_group:propose(A, {add, KeyPackage}, #{})),
            ?assertEqual({error, credential}, fuin_group:handle(B, Sent(KeyPackage), #{}))
        end
     || KeyPackage <- [Plain, Narrow]
    ],
    {Able, _} = versed(Suite, ~"e"),
    ?assertEqual({error, confirmation_tag}, fuin_group:handle(B, Sent(Able), #{})),
    {group_info, GroupInfo} = wire(fuin_group:group_info(A, #{})),
    ?assertEqual({error, credential}, fuin_group:enter(GroupInfo, Plain, PlainPrivate, #{})),
    {#{~"a" := Left}, Welcome} = committed(#{~"a" => A}, ~"a", #{
        proposals => [{remove, 1}, {add, Plain}]
    }),
    {welcome, Sealed} = wire(Welcome),
    {ok, Joined} = fuin_group:join(Sealed, Plain, PlainPrivate, #{}),
    agreed(#{~"a" => Left, ~"c" => Joined}),
    {_, #{~"a" := Basic}} = created(1, #{}),
    {Certified, CertifiedPrivate} = certified(Suite, ~"f", [basic, x509]),
    ?assertEqual({error, credential}, fuin_group:commit(Basic, #{proposals => [{add, Certified}]})),
    {group_info, Unversed} = wire(fuin_group:group_info(Basic, #{})),
    ?assertEqual(
        {error, credential}, fuin_group:enter(Unversed, Certified, CertifiedPrivate, #{})
    ).

%% A member may not stop listing a credential type that is in use, by the
%% leaf of a path or by an Update.
narrowed_test() ->
    {ok, Suite} = fuin_suite:find(1),
    {First, FirstPrivate} = versed(Suite, ~"a"),
    {ok, Group} = fuin_group:create(Suite, ~"group", First, FirstPrivate, #{}),
    #{~"a" := A, ~"b" := B, ~"c" := C} = welcomed(
        #{~"a" => Group},
        ~"a",
        [{~"b", certified(Suite, ~"b", [basic, x509])}, {~"c", versed(Suite, ~"c")}],
        #{}
    ),
    #{
        tree := Tree,
        keys := Keys,
        me := Me,
        signature_key := SignatureKey,
        context := #{epoch := Epoch} = Context
    } = groups_inside(C),
    {ok, #{capabilities := Capabilities} = Mine} = fuin_tree:member(Tree, Me),
    Narrow = Mine#{capabilities := Capabilities#{credentials := [1]}},
    Pathed = fun(Template) ->
        #{path := Path} = fuin_treekem:encap(
            Suite,
            Tree,
            Keys,
            Me,
            Template,
            SignatureKey,
            Context#{epoch := Epoch + 1, tree_hash := <<>>},
            []
        ),
        forged(C, {commit, #{proposals => [], path => Path}})
    end,
    ?assertEqual({error, confirmation_tag}, fuin_group:handle(A, Pathed(Mine), #{})),
    ?assertEqual({error, credential}, fuin_group:handle(A, Pathed(Narrow), #{})),
    Updated = fun(Template) ->
        {Fresh, _} = fuin_hpke:derive_key_pair(Suite, crypto:strong_rand_bytes(32)),
        Leaf = fuin_leaf_node:sign(
            Suite,
            SignatureKey,
            Template#{encryption_key := Fresh, source := update},
            {~"group", Me}
        ),
        {ok, {proposal, Me, Ref}, Waiting} = fuin_group:handle(
            B, forged(C, {proposal, {update, Leaf}}), #{}
        ),
        fuin_group:handle(
            Waiting, forged(A, {commit, #{proposals => [{reference, Ref}], path => undefined}}), #{}
        )
    end,
    ?assertEqual({error, path}, Updated(Mine)),
    ?assertEqual({error, credential}, Updated(Narrow)).

%% A member may change its credential and what it lists by the leaf of a
%% path, if the group it leaves behind can judge it: the leaf it had before
%% no longer counts.
widened_test() ->
    {ok, Suite} = fuin_suite:find(1),
    {First, FirstPrivate} = versed(Suite, ~"a"),
    {ok, Group} = fuin_group:create(Suite, ~"group", First, FirstPrivate, #{}),
    #{~"a" := A, ~"b" := B} = welcomed(
        #{~"a" => Group}, ~"a", [{~"b", member(Suite, ~"b")}], #{}
    ),
    #{
        tree := Tree,
        keys := Keys,
        me := Me,
        signature_key := SignatureKey,
        context := #{epoch := Epoch} = Context
    } = groups_inside(B),
    {ok, #{capabilities := Capabilities} = Mine} = fuin_tree:member(Tree, Me),
    #{path := Path} = fuin_treekem:encap(
        Suite,
        Tree,
        Keys,
        Me,
        Mine#{
            credential := {x509, [~"certificate of b"]},
            capabilities := Capabilities#{credentials := [1, 2]}
        },
        SignatureKey,
        Context#{epoch := Epoch + 1, tree_hash := <<>>},
        []
    ),
    ?assertEqual(
        {error, confirmation_tag},
        fuin_group:handle(A, forged(B, {commit, #{proposals => [], path => Path}}), #{})
    ).

%% A tree in which a member does not list the credential type of another is
%% not one to join, from a Welcome or from a GroupInfo.
unjudged_test() ->
    {Suite, #{~"a" := A}} = created(1, #{}),
    {Certified, CertifiedPrivate} = certified(Suite, ~"b", [basic, x509]),
    #{tree := Tree, signature_key := SignatureKey} = groups_inside(A),
    {1, Grown} = fuin_tree:add(Tree, maps:get(leaf_node, Certified), 0),
    Carried = {2, fuin_encode:ratchet_tree(fuin_tree:to_nodes(Grown))},
    TreeHash = fuin_tree:hash(Suite, Grown),
    ?assertEqual(
        {error, credential},
        fuin_group:join(
            made_up(
                A,
                Certified,
                #{extensions => [Carried], context => #{tree_hash => TreeHash}},
                undefined
            ),
            Certified,
            CertifiedPrivate,
            #{}
        )
    ),
    {group_info, GroupInfo} = wire(fuin_group:group_info(A, #{})),
    #{extensions := [_, Pub], group_context := Context} = GroupInfo,
    Forged = fuin_welcome:sign(Suite, SignatureKey, GroupInfo#{
        group_context := Context#{tree_hash := TreeHash}, extensions := [Carried, Pub]
    }),
    {Other, OtherPrivate} = certified(Suite, ~"c", [basic, x509]),
    ?assertEqual({error, credential}, fuin_group:enter(Forged, Other, OtherPrivate, #{})).

%% A proposal that waits and would leave a member who does not list the
%% credential type of another is left out of a commit made here, alone: the
%% others that wait go in.
passed_over_test() ->
    {ok, Suite} = fuin_suite:find(1),
    {_, Alone} = created(1, #{}),
    #{~"a" := A, ~"b" := B, ~"c" := C} = joined(Suite, Alone, ~"a", [~"b", ~"c"], #{}),
    {Honest, _} = member(Suite, ~"d"),
    {Certified, _} = certified(Suite, ~"e", [basic, x509]),
    {ok, Sent, _} = fuin_group:propose(B, {add, Honest}, #{}),
    {ok, {proposal, 1, _}, Waiting} = fuin_group:handle(A, wire(Sent), #{}),
    {ok, {proposal, 2, Ref}, Spoiled} = fuin_group:handle(
        Waiting, forged(C, {proposal, {add, Certified}}), #{}
    ),
    {ok, #{welcome := Welcome, dropped := Dropped}, Staged} = fuin_group:commit(Spoiled, #{}),
    ?assertMatch({welcome, _}, Welcome),
    ?assertEqual([Ref], Dropped),
    {ok, Grown} = fuin_group:merge(Staged),
    ?assertEqual(
        [~"a", ~"b", ~"c", ~"d"],
        [Name || {_, #{credential := {basic, Name}}} <- fuin_group:members(Grown)]
    ).

%% The same for proposals that would each do alone and not together, for one
%% that does not go with what the caller gives, and for an Update.
apart_test() ->
    {ok, Suite} = fuin_suite:find(1),
    {First, FirstPrivate} = versed(Suite, ~"a"),
    {ok, Group} = fuin_group:create(Suite, ~"group", First, FirstPrivate, #{}),
    #{~"a" := A, ~"b" := B, ~"c" := C} = welcomed(
        #{~"a" => Group}, ~"a", [{~"b", versed(Suite, ~"b")}, {~"c", versed(Suite, ~"c")}], #{}
    ),
    {Plain, _} = member(Suite, ~"d"),
    {Certified, _} = certified(Suite, ~"e", [basic, x509]),
    {Other, _} = certified(Suite, ~"f", [basic, x509]),
    {_, A1} = waited(A, B, {add, Certified}),
    {Late, A2} = waited(A1, C, {add, Plain}),
    {ok, #{dropped := Dropped}, Staged} = fuin_group:commit(A2, #{}),
    ?assertEqual([Late], Dropped),
    ?assertEqual([~"a", ~"b", ~"c", ~"certificate of e"], named(Staged)),
    {Early, Spoiled} = waited(A, C, {add, Plain}),
    {ok, Renewal, _} = fuin_group:propose(B, update, #{}),
    {ok, {proposal, _, _}, A3} = fuin_group:handle(Spoiled, wire(Renewal), #{}),
    {ok, #{dropped := Given}, Mine} = fuin_group:commit(A3, #{proposals => [{add, Other}]}),
    ?assertEqual([Early], Given),
    ?assertEqual([~"a", ~"b", ~"c", ~"certificate of f"], named(Mine)),
    Narrow = listing(Suite, C, [1]),
    {Add, A4} = waited(A, B, {add, Certified}),
    {_, A5} = waited(A4, C, {update, Narrow}),
    {ok, #{dropped := Narrowed}, Narrower} = fuin_group:commit(A5, #{}),
    ?assertEqual([Add], Narrowed),
    ?assertEqual([~"a", ~"b", ~"c"], named(Narrower)),
    {Update, A6} = waited(A, C, {update, Narrow}),
    {ok, #{dropped := Given1}, Wide} = fuin_group:commit(A6, #{proposals => [{add, Other}]}),
    ?assertEqual([Update], Given1),
    ?assertEqual([~"a", ~"b", ~"c", ~"certificate of f"], named(Wide)).

%% What a proposal is held against is the group as the proposals before it
%% leave it: without a member a Remove takes out, and with the leaf an Update
%% brings in place of the one it had.
cleared_test() ->
    {ok, Suite} = fuin_suite:find(1),
    {First, FirstPrivate} = versed(Suite, ~"a"),
    {ok, Group} = fuin_group:create(Suite, ~"group", First, FirstPrivate, #{}),
    #{~"a" := A, ~"b" := B, ~"c" := C} = welcomed(
        #{~"a" => Group}, ~"a", [{~"b", versed(Suite, ~"b")}, {~"c", member(Suite, ~"c")}], #{}
    ),
    {Plain, _} = member(Suite, ~"d"),
    {Certified, _} = certified(Suite, ~"e", [basic, x509]),
    {_, A1} = waited(A, B, {remove, fuin_group:me(C)}),
    {_, A2} = waited(A1, B, {add, Certified}),
    {Spoiled, A3} = waited(A2, B, {add, Plain}),
    {ok, #{dropped := Dropped}, Without} = fuin_group:commit(A3, #{}),
    ?assertEqual([Spoiled], Dropped),
    ?assertEqual([~"a", ~"b", ~"certificate of e"], named(Without)),
    {_, A4} = waited(A, C, {update, listing(Suite, C, [1, 2])}),
    {_, A5} = waited(A4, B, {add, Certified}),
    {Late, A6} = waited(A5, B, {add, Plain}),
    {ok, #{dropped := Widened}, Wide} = fuin_group:commit(A6, #{}),
    ?assertEqual([Late], Widened),
    ?assertEqual([~"a", ~"b", ~"c", ~"certificate of e"], named(Wide)).

%% A proposal as it comes from a member who does not hold to what
%% `propose/3` allows, kept to wait.
waited(Held, Sender, Proposal) ->
    {ok, {proposal, _, Ref}, Next} = fuin_group:handle(
        Held, forged(Sender, {proposal, Proposal}), #{}
    ),
    {Ref, Next}.

%% The members after a commit made here: the name, or the first certificate.
named(Staged) ->
    {ok, Next} = fuin_group:merge(Staged),
    [
        case Credential of
            {basic, Name} -> Name;
            {x509, [Certificate | _]} -> Certificate
        end
     || {_, #{credential := Credential}} <- fuin_group:members(Next)
    ].

%% A leaf for an Update of a member, that lists the credential types given.
listing(Suite, Group, Types) ->
    #{signature_key := SignatureKey, me := Me, tree := Tree} = groups_inside(Group),
    {ok, #{capabilities := Capabilities} = Held} = fuin_tree:member(Tree, Me),
    {Fresh, _} = fuin_hpke:derive_key_pair(Suite, crypto:strong_rand_bytes(32)),
    fuin_leaf_node:sign(
        Suite,
        SignatureKey,
        Held#{
            encryption_key := Fresh,
            source := update,
            capabilities := Capabilities#{credentials := Types}
        },
        {~"group", Me}
    ).

%% What waits can be read, and a commit leaves out what the caller names.
set_aside_test() ->
    {Suite, Alone} = created(1, #{}),
    #{~"a" := A, ~"b" := B} = joined(Suite, Alone, ~"a", [~"b"], #{}),
    ?assertEqual([], fuin_group:proposals(A)),
    {Wanted, _} = member(Suite, ~"c"),
    {Unwanted, _} = member(Suite, ~"d"),
    {ok, First, B1} = fuin_group:propose(B, {add, Wanted}, #{}),
    {ok, Second, _} = fuin_group:propose(B1, {add, Unwanted}, #{}),
    {ok, {proposal, 1, Keep}, A1} = fuin_group:handle(A, wire(First), #{}),
    {ok, {proposal, 1, Leave}, A2} = fuin_group:handle(A1, wire(Second), #{}),
    ?assertEqual(
        [{Keep, 1, {add, Wanted}}, {Leave, 1, {add, Unwanted}}], fuin_group:proposals(A2)
    ),
    {ok, #{dropped := Dropped}, Staged} = fuin_group:commit(A2, #{leave => [Leave, ~"no such"]}),
    ?assertEqual([Leave], Dropped),
    {ok, Next} = fuin_group:merge(Staged),
    ?assertEqual(
        [~"a", ~"b", ~"c"],
        [Name || {_, #{credential := {basic, Name}}} <- fuin_group:members(Next)]
    ),
    ?assertEqual([], fuin_group:proposals(Next)),
    {ok, #{dropped := All, welcome := Welcome}, _} = fuin_group:commit(A2, #{
        leave => [Keep, Leave]
    }),
    ?assertEqual([Keep, Leave], All),
    ?assertEqual(undefined, Welcome),
    ?assertError(badarg, apply(fuin_group, commit, [A2, #{leave => [not_a_reference]}])),
    ?assertError(badarg, apply(fuin_group, commit, [A2, #{leave => Leave}])),
    ?assertError(badarg, apply(fuin_group, proposals, [not_a_group])).

%% A signature key that is not in the encoding of the suite is told apart from
%% a signature that does not hold, where a key package is given and where one
%% comes in.
miscoded_test() ->
    {Suite, Alone} = created(2, #{}),
    #{~"a" := A, ~"b" := B} = joined(Suite, Alone, ~"a", [~"b"], #{}),
    {#{leaf_node := #{signature_key := Key} = Leaf} = KeyPackage, _} = member(Suite, ~"c"),
    Compressed = KeyPackage#{leaf_node := Leaf#{signature_key := squeezed(Key)}},
    ?assertEqual(
        {error, signature_key}, fuin_group:commit(A, #{proposals => [{add, Compressed}]})
    ),
    ?assertEqual({error, signature_key}, fuin_group:propose(A, {add, Compressed}, #{})),
    ?assertEqual(
        {error, signature_key},
        fuin_group:handle(
            A,
            forged(B, {commit, #{proposals => [{proposal, {add, Compressed}}], path => undefined}}),
            #{}
        )
    ),
    {ok, {proposal, _, Ref}, Waiting} = fuin_group:handle(
        A, forged(B, {proposal, {add, Compressed}}), #{}
    ),
    {ok, #{dropped := Dropped, welcome := Welcome}, _} = fuin_group:commit(Waiting, #{}),
    ?assertEqual([Ref], Dropped),
    ?assertEqual(undefined, Welcome).

%% So is the key of whoever signed a GroupInfo, of a member in the tree that
%% comes with it, and of whoever comes in by a commit of their own.
miscoded_outside_test() ->
    {Suite, Alone} = created(2, #{}),
    {Brought, Kept} = member(Suite, ~"b"),
    {ok, #{welcome := {welcome, Welcome}}, Staged} = fuin_group:commit(maps:get(~"a", Alone), #{
        proposals => [{add, Brought}], ratchet_tree => false
    }),
    {ok, A} = fuin_group:merge(Staged),
    [{leaf, #{signature_key := Key} = First}, Parent, {leaf, #{signature_key := Other} = Last}] =
        fuin_group:tree(A),
    Signer = [{leaf, First#{signature_key := squeezed(Key)}}, Parent, {leaf, Last}],
    Member = [{leaf, First}, Parent, {leaf, Last#{signature_key := squeezed(Other)}}],
    ?assertEqual(
        {error, signature_key}, fuin_group:join(Welcome, Brought, Kept, #{tree => Signer})
    ),
    #{signature_key := SignatureKey, context := Context} = groups_inside(A),
    {group_info, GroupInfo} = wire(fuin_group:group_info(A, #{})),
    #{extensions := [_, Pub], group_context := Signed} = GroupInfo,
    {KeyPackage, Private} = member(Suite, ~"c"),
    ?assertEqual(
        {error, signature_key},
        fuin_group:enter(
            GroupInfo#{extensions := [{2, fuin_encode:ratchet_tree(Signer)}, Pub]},
            KeyPackage,
            Private,
            #{}
        )
    ),
    {ok, Tree} = fuin_tree:from_nodes(Member, 8),
    Forged = fuin_welcome:sign(Suite, SignatureKey, GroupInfo#{
        group_context := Signed#{tree_hash := fuin_tree:hash(Suite, Tree)},
        extensions := [{2, fuin_encode:ratchet_tree(Member)}, Pub]
    }),
    ?assertEqual({error, signature_key}, fuin_group:enter(Forged, KeyPackage, Private, #{})),
    {ok, Commit, C} = fuin_group:enter(GroupInfo, KeyPackage, Private, #{}),
    {public_message, #{content := #{content := {commit, #{path := #{} = Path}}}}} = Commit,
    #{leaf_node := #{signature_key := Mine} = Leaf} = Path,
    Squeezed = altered(C, Commit, Context, #{
        commit => #{path => Path#{leaf_node := Leaf#{signature_key := squeezed(Mine)}}}
    }),
    ?assertEqual(
        {error, signature_key}, fuin_group:handle(A, Squeezed, #{external => join})
    ),
    ?assertMatch(
        {ok, {entered, 2, undefined}, _}, fuin_group:handle(A, wire(Commit), #{external => join})
    ).

%% And the key of a leaf that a member brings with a commit.
miscoded_path_test() ->
    {Suite, Alone} = created(1, #{}),
    #{~"a" := A, ~"b" := B} = joined(Suite, Alone, ~"a", [~"b"], #{}),
    #{tree := Tree, keys := Keys, me := Me, signature_key := SignatureKey, context := Context} =
        groups_inside(B),
    {ok, Mine} = fuin_tree:member(Tree, Me),
    #{epoch := Epoch} = Context,
    #{path := Path} = fuin_treekem:encap(
        Suite,
        Tree,
        Keys,
        Me,
        Mine,
        SignatureKey,
        Context#{epoch := Epoch + 1, tree_hash := <<>>},
        []
    ),
    #{leaf_node := Leaf} = Path,
    Miscoded = Path#{leaf_node := Leaf#{signature_key := <<1, 0:248>>}},
    ?assertEqual(
        {error, signature_key},
        fuin_group:handle(A, forged(B, {commit, #{proposals => [], path => Miscoded}}), #{})
    ).

%% An ECDSA public key as a compressed point, which RFC 9420 does not allow.
squeezed(<<4, Point/binary>>) ->
    Half = byte_size(Point) div 2,
    <<X:Half/binary, Y:Half/binary>> = Point,
    <<(2 + binary:last(Y) band 1), X/binary>>.

%% Sender data that names a blank leaf or one outside the tree: the sender
%% is looked up before anything is opened.
stray_test() ->
    {ok, Suite} = fuin_suite:find(1),
    {KeyPackage, Private} = member(Suite, ~"a"),
    {ok, A0} = fuin_group:create(Suite, ~"group", KeyPackage, Private, #{}),
    [B, C, {DKeyPackage, DPrivate}] = [member(Suite, Name) || Name <- [~"b", ~"c", ~"d"]],
    {ok, #{welcome := Welcome}, Staged} = fuin_group:commit(A0, #{
        proposals => [{add, Each} || {Each, _} <- [B, C, {DKeyPackage, DPrivate}]]
    }),
    {ok, A1} = fuin_group:merge(Staged),
    {welcome, Sealed} = wire(Welcome),
    {ok, D1} = fuin_group:join(Sealed, DKeyPackage, DPrivate, #{}),
    {ok, #{commit := Commit}, Staged1} = fuin_group:commit(A1, #{proposals => [{remove, 1}]}),
    {ok, A2} = fuin_group:merge(Staged1),
    {ok, {commit, 0}, D2} = fuin_group:handle(D1, wire(Commit), #{}),
    {ok, {private_message, Message}, _} = fuin_group:seal(A2, ~"hi", #{}),
    #{secrets := #{sender_data := Secret}} = groups_inside(A2),
    {ok, SenderData} = fuin_framing:open_sender(Suite, Secret, Message),
    [
        ?assertEqual(
            {error, sender},
            fuin_group:handle(
                D2,
                {private_message, resent(Suite, Secret, Message, SenderData#{leaf := Leaf})},
                #{}
            )
        )
     || Leaf <- [1, 4, 16#FFFFFFFF]
    ],
    ?assertMatch(
        {ok, {application, 0, ~"hi"}, _},
        fuin_group:handle(D2, wire({private_message, Message}), #{})
    ).

resent(Suite, Secret, Message, SenderData) ->
    #{group_id := GroupId, epoch := Epoch, content_type := Type, ciphertext := Ciphertext} =
        Message,
    {Key, Nonce} = fuin_key_schedule:sender_data(Suite, Secret, Ciphertext),
    Message#{
        encrypted_sender_data := fuin_suite:seal(
            Suite,
            Key,
            Nonce,
            fuin_encode:sender_data_aad(GroupId, Epoch, Type),
            fuin_encode:sender_data(SenderData)
        )
    }.

%% Proposals from outside the group, section 12.1.8.

%% An external sender proposes each thing it may, a member commits it by
%% reference and the others follow.
external_test_() ->
    [
        {timeout, 120,
            {integer_to_list(Id), fun() ->
                {ok, Suite} = fuin_suite:find(Id),
                {Signer, Groups0} = served(Suite, [~"a", ~"b", ~"c", ~"d"]),
                [A0 | _] = Groups0,
                ?assertMatch(
                    [#{credential := {basic, ~"ds"}}], fuin_group:external_senders(A0)
                ),
                GroupId = fuin_group:id(A0),
                Known = #{psks => #{~"id" => ~"a pre-shared key"}},

                Remove = fuin_outside:propose(Suite, Signer, GroupId, 1, 0, {remove, 3}),
                Groups1 = [_, _, _] = carried(Groups0, Remove, {external, 0}, Known),

                {KeyPackage, Private} = member(Suite, ~"e"),
                Add = fuin_outside:propose(Suite, Signer, GroupId, 2, 0, {add, KeyPackage}),
                {[A2 | _] = Groups2, Welcome} = settled(Groups1, Add, {external, 0}, Known),
                {welcome, Sealed} = wire(Welcome),
                {ok, E} = fuin_group:join(Sealed, KeyPackage, Private, #{}),
                ?assertEqual(
                    fuin_group:authenticator(A2), fuin_group:authenticator(E)
                ),

                Psk = fuin_outside:propose(Suite, Signer, GroupId, 3, 0, {psk, ~"id"}),
                Groups3 = [_, _, _] = carried(Groups2, Psk, {external, 0}, Known),

                Resumed = fuin_outside:propose(Suite, Signer, GroupId, 4, 0, {resumption, 3}),
                Groups4 = [_, _, _] = carried(Groups3, Resumed, {external, 0}, Known),

                Bare = fuin_outside:propose(Suite, Signer, GroupId, 5, 0, {extensions, []}),
                [A5, _, _] = carried(Groups4, Bare, {external, 0}, Known),
                ?assertEqual([], fuin_group:external_senders(A5)),
                ?assertEqual(6, fuin_group:epoch(A5)),
                Late = fuin_outside:propose(Suite, Signer, GroupId, 6, 0, {remove, 1}),
                ?assertEqual({error, sender}, fuin_group:handle(A5, wire(Late), #{}))
            end}}
     || Id <- lists:seq(1, 7)
    ].

%% Someone outside asks to be added, and is taken only when the caller says.
ask_test_() ->
    [
        {timeout, 120,
            {integer_to_list(Id), fun() ->
                {ok, Suite} = fuin_suite:find(Id),
                [A, B] = grown(Suite, [~"a", ~"b"], #{}),
                {KeyPackage, Private} = member(Suite, ~"c"),
                Ask = wire(fuin_outside:ask(KeyPackage, Private, fuin_group:id(A), 1)),
                ?assertEqual({error, unsupported}, fuin_group:handle(A, Ask, #{})),
                ?assertEqual(
                    {error, unsupported}, fuin_group:handle(A, Ask, #{new_member => false})
                ),
                {ok, {proposal, new_member, Ref}, A1} =
                    fuin_group:handle(A, Ask, #{new_member => true}),
                ?assertEqual([{Ref, new_member, {add, KeyPackage}}], fuin_group:proposals(A1)),
                {ok, {proposal, new_member, Ref}, B1} =
                    fuin_group:handle(B, Ask, #{new_member => true}),
                {ok, #{commit := Commit, welcome := Welcome, dropped := []}, Staged} =
                    fuin_group:commit(A1, #{}),
                {ok, A2} = fuin_group:merge(Staged),
                {ok, {commit, 0}, B2} = fuin_group:handle(B1, wire(Commit), #{}),
                {welcome, Sealed} = wire(Welcome),
                {ok, C2} = fuin_group:join(Sealed, KeyPackage, Private, #{}),
                ?assertEqual(
                    [fuin_group:authenticator(A2), fuin_group:authenticator(A2)],
                    [fuin_group:authenticator(B2), fuin_group:authenticator(C2)]
                )
            end}}
     || Id <- lists:seq(1, 7)
    ].

%% A request to be added goes into the commit itself, after what goes by
%% reference, so a member that refused the request follows the commit. What
%% `leave` names stays out.
carried_test_() ->
    [
        {timeout, 120,
            {integer_to_list(Id), fun() ->
                {ok, Suite} = fuin_suite:find(Id),
                {Signer, [A, B, C]} = served(Suite, [~"a", ~"b", ~"c"]),
                {KeyPackage, Private} = member(Suite, ~"d"),
                GroupId = fuin_group:id(A),
                Ask = wire(fuin_outside:ask(KeyPackage, Private, GroupId, 1)),
                Remove = wire(fuin_outside:propose(Suite, Signer, GroupId, 1, 0, {remove, 2})),
                Opts = #{new_member => true},
                {ok, {proposal, new_member, Asked}, A1} = fuin_group:handle(A, Ask, Opts),
                {ok, {proposal, {external, 0}, Removed}, A2} = fuin_group:handle(A1, Remove, #{}),
                ?assertEqual({error, unsupported}, fuin_group:handle(B, Ask, #{})),
                {ok, _, B1} = fuin_group:handle(B, Remove, #{}),
                {ok, _, C1} = fuin_group:handle(C, Remove, #{}),

                {ok, #{commit := Without, welcome := undefined, dropped := [Asked]}, _} =
                    fuin_group:commit(A2, #{leave => [Asked], wire => public_message}),
                ?assertMatch(
                    {public_message, #{
                        content := #{content := {commit, #{proposals := [{reference, Removed}]}}}
                    }},
                    Without
                ),

                {ok, #{commit := Commit, welcome := Welcome, dropped := []}, Staged} =
                    fuin_group:commit(A2, #{wire => public_message}),
                ?assertMatch(
                    {public_message, #{
                        content := #{
                            content :=
                                {commit, #{
                                    proposals := [
                                        {reference, Removed}, {proposal, {add, KeyPackage}}
                                    ]
                                }}
                        }
                    }},
                    Commit
                ),
                {ok, A3} = fuin_group:merge(Staged),
                {ok, {commit, 0}, B2} = fuin_group:handle(B1, wire(Commit), #{}),
                ?assertMatch({ok, {removed, _}, _}, fuin_group:handle(C1, wire(Commit), #{})),
                {welcome, Sealed} = wire(Welcome),
                {ok, D} = fuin_group:join(Sealed, KeyPackage, Private, #{}),
                ?assertEqual(
                    [fuin_group:authenticator(A3), fuin_group:authenticator(A3)],
                    [fuin_group:authenticator(B2), fuin_group:authenticator(D)]
                ),
                ?assertEqual([], fuin_group:proposals(A3)),
                {ok, Message, _} = fuin_group:seal(D, ~"hello", #{}),
                ?assertMatch(
                    {ok, {application, _, ~"hello"}, _}, fuin_group:handle(B2, wire(Message), #{})
                )
            end}}
     || Id <- lists:seq(1, 7)
    ].

%% When what waits cannot all be committed, a request that can is still
%% carried, and a member that never got it follows. A request for a key
%% package that a member adds too is the one left out.
narrowed_test_() ->
    [
        {timeout, 120,
            {integer_to_list(Id), fun() ->
                {ok, Suite} = fuin_suite:find(Id),
                {Signer, [A, B]} = served(Suite, [~"a", ~"b"]),
                {KeyPackage, Private} = member(Suite, ~"d"),
                GroupId = fuin_group:id(A),
                Opts = #{new_member => true},
                Ask = wire(fuin_outside:ask(KeyPackage, Private, GroupId, 1)),
                Self = wire(fuin_outside:propose(Suite, Signer, GroupId, 1, 0, {remove, 0})),
                {ok, {proposal, new_member, Asked}, A1} = fuin_group:handle(A, Ask, Opts),
                {ok, {proposal, {external, 0}, Removed}, A2} = fuin_group:handle(A1, Self, #{}),
                {ok, _, B1} = fuin_group:handle(B, Self, #{}),
                {ok, #{commit := Commit, dropped := [Removed]}, _} =
                    fuin_group:commit(A2, #{wire => public_message}),
                ?assertEqual([{proposal, {add, KeyPackage}}], carrying(Commit)),
                ?assertMatch({ok, {commit, 0}, _}, fuin_group:handle(B1, wire(Commit), #{})),

                {ok, #{commit := Inline, dropped := [Asked]}, _} =
                    fuin_group:commit(A1, #{
                        wire => public_message, proposals => [{add, KeyPackage}]
                    }),
                ?assertEqual([{proposal, {add, KeyPackage}}], carrying(Inline)),
                ?assertMatch({ok, {commit, 0}, _}, fuin_group:handle(B, wire(Inline), #{})),

                Added = wire(fuin_outside:propose(Suite, Signer, GroupId, 1, 0, {add, KeyPackage})),
                {ok, {proposal, {external, 0}, Listed}, A3} = fuin_group:handle(A1, Added, #{}),
                {ok, _, B3} = fuin_group:handle(B, Added, #{}),
                {ok, #{commit := Both, dropped := [Asked]}, _} =
                    fuin_group:commit(A3, #{wire => public_message}),
                ?assertEqual([{reference, Listed}], carrying(Both)),
                ?assertMatch({ok, {commit, 0}, _}, fuin_group:handle(B3, wire(Both), #{}))
            end}}
     || Id <- lists:seq(1, 7)
    ].

%% The proposals a public commit names, as they stand in it.
carrying({public_message, #{content := #{content := {commit, #{proposals := Proposals}}}}}) ->
    Proposals.

%% A request named by reference in a commit from another is found by one who
%% took it, up to the tag this commit does not have, and not by one who did
%% not.
referred_test() ->
    {ok, Suite} = fuin_suite:find(1),
    [A, B, C] = grown(Suite, [~"a", ~"b", ~"c"], #{}),
    {KeyPackage, Private} = member(Suite, ~"d"),
    Ask = wire(fuin_outside:ask(KeyPackage, Private, fuin_group:id(A), 1)),
    Opts = #{new_member => true},
    {ok, {proposal, new_member, Asked}, A1} = fuin_group:handle(A, Ask, Opts),
    {ok, _, B1} = fuin_group:handle(B, Ask, Opts),
    Commit = forged(A1, {commit, #{proposals => [{reference, Asked}], path => undefined}}),
    ?assertEqual({error, confirmation_tag}, fuin_group:handle(B1, Commit, #{})),
    ?assertEqual({error, unknown_proposal}, fuin_group:handle(C, Commit, #{})).

%% What is refused, and why.
shut_out_test_() ->
    {ok, Suite} = fuin_suite:find(1),
    {Signer, [A | _]} = served(Suite, [~"a", ~"b", ~"c"]),
    [Plain | _] = grown(Suite, [~"a", ~"b"], #{}),
    {_, Other} = fuin_suite:key_pair(Suite),
    GroupId = fuin_group:id(A),
    {KeyPackage, Private} = member(Suite, ~"d"),
    {Strange, _} = member(Suite, ~"e"),
    Proposal = fuin_outside:propose(Suite, Signer, GroupId, 1, 0, {remove, 1}),
    {public_message, Public} = Proposal,
    Ask = fuin_outside:ask(KeyPackage, Private, GroupId, 1),
    {public_message, #{content := Asked} = Asking} = Ask,
    Opts = #{new_member => true},
    [
        %% No list of external senders in the group, and a place past its end.
        ?_assertEqual({error, sender}, fuin_group:handle(Plain, wire(Proposal), #{})),
        ?_assertEqual(
            {error, sender},
            fuin_group:handle(
                A, wire(fuin_outside:propose(Suite, Signer, GroupId, 1, 1, {remove, 1})), #{}
            )
        ),
        ?_assertEqual(
            {error, sender},
            fuin_group:handle(
                A,
                wire(fuin_outside:propose(Suite, Signer, GroupId, 1, 16#FFFFFFFF, {remove, 1})),
                #{}
            )
        ),
        %% Another key than the one the group lists.
        ?_assertEqual(
            {error, signature},
            fuin_group:handle(
                A, wire(fuin_outside:propose(Suite, Other, GroupId, 1, 0, {remove, 1})), #{}
            )
        ),
        %% Another epoch, and another group.
        ?_assertEqual(
            {error, epoch},
            fuin_group:handle(
                A, wire(fuin_outside:propose(Suite, Signer, GroupId, 2, 0, {remove, 1})), #{}
            )
        ),
        ?_assertEqual(
            {error, epoch},
            fuin_group:handle(
                A, wire(fuin_outside:propose(Suite, Signer, ~"other", 1, 0, {remove, 1})), #{}
            )
        ),
        %% A membership tag, which someone outside cannot have.
        ?_assertEqual(
            {error, membership_tag},
            fuin_group:handle(A, {public_message, Public#{membership_tag := ~"a tag"}}, #{})
        ),
        ?_assertEqual(
            {error, membership_tag},
            fuin_group:handle(A, {public_message, Asking#{membership_tag := ~"a tag"}}, Opts)
        ),
        %% Changed after it was signed.
        ?_assertEqual(
            {error, signature},
            fuin_group:handle(
                A,
                {public_message, Public#{
                    content := (maps:get(content, Public))#{content := {proposal, {remove, 2}}}
                }},
                #{}
            )
        ),
        %% Someone who asks may only ask for itself, and with its own key.
        ?_assertEqual(
            {error, signature},
            fuin_group:handle(
                A,
                {public_message, Asking#{content := Asked#{content := {proposal, {add, Strange}}}}},
                Opts
            )
        ),
        ?_assertEqual(
            {error, sender},
            fuin_group:handle(
                A,
                {public_message, Asking#{content := Asked#{content := {proposal, {remove, 1}}}}},
                Opts
            )
        ),
        ?_assertEqual(
            {error, epoch},
            fuin_group:handle(A, wire(fuin_outside:ask(KeyPackage, Private, GroupId, 2)), Opts)
        ),
        %% A key package of another suite: one with keys of another kind, and
        %% one whose keys could be this suite's.
        ?_assertEqual(
            {error, signature_key}, fuin_group:handle(A, wire(requested(2, GroupId)), Opts)
        ),
        ?_assertEqual(
            {error, cipher_suite}, fuin_group:handle(A, wire(requested(3, GroupId)), Opts)
        )
    ].

requested(Id, GroupId) ->
    {ok, Suite} = fuin_suite:find(Id),
    {KeyPackage, Private} = member(Suite, ~"f"),
    fuin_outside:ask(KeyPackage, Private, GroupId, 1).

%% What a sender outside may not send does not reach the list: an Update, an
%% ExternalInit, a commit.
kinds_test_() ->
    {ok, Suite} = fuin_suite:find(1),
    {Signer, [A | _]} = served(Suite, [~"a", ~"b"]),
    {_, Leaf} = hd(fuin_group:members(A)),
    [
        ?_assertEqual({error, sender}, fuin_group:handle(A, posed(Suite, Signer, A, Content), #{}))
     || Content <- [
            {proposal, {update, Leaf}},
            {proposal, {external_init, ~"kem output"}},
            {commit, #{proposals => [], path => undefined}}
        ]
    ].

%% A ReInit from outside waits like any other and is not committed: a commit
%% made here leaves it out.
reinit_test() ->
    {ok, Suite} = fuin_suite:find(1),
    {Signer, [A, B]} = served(Suite, [~"a", ~"b"]),
    ReInit =
        {proposal,
            {reinit, #{
                group_id => ~"next", version => 1, cipher_suite => 1, extensions => []
            }}},
    Message = posed(Suite, Signer, A, ReInit),
    {ok, {proposal, {external, 0}, Ref}, A1} = fuin_group:handle(A, Message, #{}),
    {ok, {proposal, {external, 0}, Ref}, _} = fuin_group:handle(B, Message, #{}),
    ?assertMatch({ok, #{dropped := [Ref]}, _}, fuin_group:commit(A1, #{})).

%% The list of external senders is read when a group is made and when it is
%% proposed, and a body that does not read is refused.
extension_test_() ->
    {ok, Suite} = fuin_suite:find(1),
    {KeyPackage, Private} = member(Suite, ~"a"),
    {Public, _} = fuin_suite:key_pair(Suite),
    First = #{signature_key => Public, credential => {basic, ~"ds"}},
    Senders = [First, #{signature_key => ~"key", credential => {x509, [~"first", ~"second"]}}],
    Data = fuin_encode:external_senders(Senders),
    [Plain | _] = grown(Suite, [~"a", ~"b"], #{}),
    [
        ?_assertMatch(
            {ok, _},
            fuin_group:create(Suite, ~"group", KeyPackage, Private, #{extensions => [{5, Data}]})
        ),
        ?_assertEqual(
            {error, extensions},
            fuin_group:create(Suite, ~"group", KeyPackage, Private, #{
                extensions => [{5, ~"no list"}]
            })
        ),
        ?_assertEqual(
            {error, extensions},
            fuin_group:create(Suite, ~"group", KeyPackage, Private, #{
                extensions => [{5, Data}, {5, Data}]
            })
        ),
        ?_assertEqual(
            {error, extensions}, fuin_group:propose(Plain, {extensions, [{5, ~"no list"}]}, #{})
        ),
        ?_assertMatch({ok, _, _}, fuin_group:propose(Plain, {extensions, [{5, Data}]}, #{})),
        ?_assertEqual([], fuin_group:external_senders(Plain)),
        ?_assertError(badarg, apply(fuin_group, external_senders, [not_a_group]))
    ].

%% A key in the list that is not one of the suite is found when it is used.
miscoded_sender_test() ->
    {ok, Suite} = fuin_suite:find(2),
    {_, Signer} = fuin_suite:key_pair(Suite),
    Senders = [#{signature_key => ~"not a point", credential => {basic, ~"ds"}}],
    [A | _] = grown(Suite, [~"a", ~"b"], #{
        extensions => [{5, fuin_encode:external_senders(Senders)}]
    }),
    Message = fuin_outside:propose(Suite, Signer, fuin_group:id(A), 1, 0, {remove, 1}),
    ?assertEqual({error, signature_key}, fuin_group:handle(A, wire(Message), #{})).

%% A key package that no commit could take does not wait. One whose
%% credential does not fit the members waits, and a commit leaves it out.
unfit_test() ->
    {ok, Suite} = fuin_suite:find(1),
    [A | _] = grown(Suite, [~"a", ~"b"], #{}),
    {Certified, CertifiedPrivate} = fuin_key_package:new(
        Suite,
        fuin_suite:key_pair(Suite),
        {x509, [~"certificate"]},
        {0, 1 bsl 40},
        #{credentials => [x509]}
    ),
    Ask = wire(fuin_outside:ask(Certified, CertifiedPrivate, fuin_group:id(A), 1)),
    ?assertEqual({error, credential}, fuin_group:propose(A, {add, Certified}, #{})),
    {ok, {proposal, new_member, Ref}, A1} = fuin_group:handle(A, Ask, #{new_member => true}),
    ?assertMatch({ok, #{dropped := [Ref], welcome := undefined}, _}, fuin_group:commit(A1, #{})),
    {Old, OldPrivate} = fuin_key_package:new(Suite, fuin_suite:key_pair(Suite), ~"c", {0, 1}),
    Late = wire(fuin_outside:ask(Old, OldPrivate, fuin_group:id(A), 1)),
    ?assertEqual({error, lifetime}, fuin_group:handle(A, Late, #{new_member => true, now => 2})),
    ?assertMatch({ok, _, _}, fuin_group:handle(A, Late, #{new_member => true})).

%% What comes from outside waits with the rest, up to the limit of the
%% A sender is found by its place in the list, and a place past the end is
%% no sender.
place_test() ->
    {ok, Suite} = fuin_suite:find(1),
    Keys = [fuin_suite:key_pair(Suite) || _ <- [1, 2, 3]],
    Senders = [#{signature_key => Public, credential => {basic, ~"ds"}} || {Public, _} <- Keys],
    {KeyPackage, Private} = member(Suite, ~"a"),
    {ok, A} = fuin_group:create(Suite, ~"group", KeyPackage, Private, #{
        extensions => [{5, fuin_encode:external_senders(Senders)}]
    }),
    [{_, First}, {_, Second}, {_, Third}] = Keys,
    [
        ?assertMatch(
            {Index, {ok, {proposal, {external, Index}, _}, _}},
            {Index,
                fuin_group:handle(
                    A, wire(fuin_outside:propose(Suite, Key, ~"group", 0, Index, {remove, 0})), #{}
                )}
        )
     || {Index, Key} <- [{0, First}, {1, Second}, {2, Third}]
    ],
    [
        ?assertEqual(
            {Index, {error, Reason}},
            {Index,
                fuin_group:handle(
                    A, wire(fuin_outside:propose(Suite, Key, ~"group", 0, Index, {remove, 0})), #{}
                )}
        )
     || {Index, Key, Reason} <- [{3, Third, sender}, {1, Third, signature}, {2, First, signature}]
    ].

%% group, and the same message again is the same proposal.
limit_test() ->
    {ok, Suite} = fuin_suite:find(1),
    {Public, Signer} = fuin_suite:key_pair(Suite),
    Senders = [#{signature_key => Public, credential => {basic, ~"ds"}}],
    {KeyPackage, Private} = member(Suite, ~"a"),
    {ok, A} = fuin_group:create(Suite, ~"group", KeyPackage, Private, #{
        extensions => [{5, fuin_encode:external_senders(Senders)}], max_proposals => 2
    }),
    [First, Second, Third] = [
        wire(fuin_outside:propose(Suite, Signer, ~"group", 0, 0, {psk, Id}))
     || Id <- [~"one", ~"two", ~"three"]
    ],
    {ok, {proposal, {external, 0}, Ref}, A1} = fuin_group:handle(A, First, #{}),
    {ok, {proposal, {external, 0}, Ref}, A1} = fuin_group:handle(A1, First, #{}),
    {ok, _, A2} = fuin_group:handle(A1, Second, #{}),
    ?assertEqual({error, too_many}, fuin_group:handle(A2, Third, #{})).

%% A credential that no leaf may hold is not one for an external sender.
credential_test_() ->
    {ok, Suite} = fuin_suite:find(1),
    {KeyPackage, Private} = member(Suite, ~"a"),
    [
        ?_assertEqual(
            {error, extensions},
            fuin_group:create(Suite, ~"group", KeyPackage, Private, #{
                extensions => [
                    {5,
                        fuin_encode:external_senders([
                            #{signature_key => ~"key", credential => {x509, Chain}}
                        ])}
                ]
            })
        )
     || Chain <- [[], [<<>>], [~"certificate" || _ <- lists:seq(1, 17)]]
    ].

%% Groups for proposals from outside: each member's own view, in a list.

%% A group that lists one external sender, and that sender's private key.
served(Suite, Names) ->
    {Public, Private} = fuin_suite:key_pair(Suite),
    Senders = [#{signature_key => Public, credential => {basic, ~"ds"}}],
    {Private, grown(Suite, Names, #{extensions => [{5, fuin_encode:external_senders(Senders)}]})}.

%% A group of those names, each one's own view of it, the first one's first.
grown(Suite, Names, Opts) ->
    [{KeyPackage, Private} | Others] = [member(Suite, Name) || Name <- Names],
    {ok, Alone} = fuin_group:create(Suite, ~"group", KeyPackage, Private, Opts),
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

%% Everyone takes a proposal from outside, the first one commits what waits
%% and those who stay follow.
carried(Groups, Message, Sender, Opts) ->
    {Next, _} = settled(Groups, Message, Sender, Opts),
    Next.

-spec settled([fuin_group:t()], fuin_wire:message(), fuin_group:proposer(), dynamic()) ->
    {[fuin_group:t()], fuin_wire:message() | undefined}.
settled(Groups, Message, Sender, Opts) ->
    Taken = [
        begin
            {ok, {proposal, Sender, _}, Next} = fuin_group:handle(Group, wire(Message), Opts),
            ?assertMatch([{_, Sender, _}], fuin_group:proposals(Next)),
            Next
        end
     || Group <- Groups
    ],
    [Committer | Others] = Taken,
    {ok, #{commit := Commit, welcome := Welcome, dropped := []}, Staged} =
        fuin_group:commit(Committer, Opts),
    {ok, Mine} = fuin_group:merge(Staged),
    %% Those the commit removed are gone, and no one else may be.
    Results = [fuin_group:handle(Group, wire(Commit), Opts) || Group <- Others],
    ?assertEqual([], [Reason || {error, Reason} <- Results]),
    Followed = [Next || {ok, {commit, _}, Next} <- Results],
    [
        ?assertEqual(fuin_group:authenticator(Mine), fuin_group:authenticator(Each))
     || Each <- Followed
    ],
    {[Mine | Followed], Welcome}.

%% Content signed by the external sender of a group, whatever it is. The
%% signature of a sender outside covers no group context.
posed(Suite, Signer, Group, Content) ->
    Framed = #{
        group_id => fuin_group:id(Group),
        epoch => fuin_group:epoch(Group),
        sender => {external, 0},
        authenticated_data => <<>>,
        content => Content
    },
    Context = #{
        version => 1,
        cipher_suite => maps:get(id, Suite),
        group_id => fuin_group:id(Group),
        epoch => fuin_group:epoch(Group),
        tree_hash => <<>>,
        confirmed_transcript_hash => <<>>,
        extensions => []
    },
    Signature = fuin_crypto:sign_with_label(
        Suite, Signer, ~"FramedContentTBS", fuin_encode:content_tbs(public_message, Framed, Context)
    ),
    Tag =
        case Content of
            {commit, _} -> ~"tag";
            _ -> undefined
        end,
    wire(
        {public_message, #{
            content => Framed,
            auth => #{signature => Signature, confirmation_tag => Tag},
            membership_tag => undefined
        }}
    ).

new_member_option_test() ->
    {ok, Suite} = fuin_suite:find(1),
    [A | _] = grown(Suite, [~"a", ~"b"], #{}),
    Ask = wire(requested(1, fuin_group:id(A))),
    ?assertError(badarg, apply(fuin_group, handle, [A, Ask, #{new_member => yes}])).
