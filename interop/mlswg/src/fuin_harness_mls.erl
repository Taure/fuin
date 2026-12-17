-module(fuin_harness_mls).
-moduledoc """
What each call of the interop harness does with fuin. No process here: a call
takes the groups and key packages the harness holds and gives them back.

fuin refuses a message of another epoch and leaves late messages to the
caller. This caller keeps the group of the last epochs beside the current
one, and opens a late application message with the group of its epoch.

An answer never carries a secret. A failure is the atom fuin gave, and a crash
is the name of the function it happened in.
""".

-export([new/0, call/3]).

-export_type([items/0, answer/0]).

-type item() ::
    {state, #{
        group := fuin_group:t(),
        past := [fuin_group:t()],
        wire := fuin_wire:wire_format(),
        psks := psks()
    }}
    | {transaction, #{
        key_package := fuin_wire:key_package(),
        private := fuin_key_package:private(),
        psks := psks()
    }}.
-type psks() :: #{binary() => binary()}.
-opaque items() :: #{next := pos_integer(), held := #{pos_integer() => item()}}.
-type answer() :: {ok, map()} | {error, atom()} | {crash, binary()}.

-define(SUITES, [1, 2, 3, 4, 5, 6, 7]).
-define(HOUR, 3600).
-define(DAY, 86400).
-define(PAST, 2).

-spec new() -> items().
new() ->
    #{next => 1, held => #{}}.

-spec call(atom(), map(), items()) -> {answer(), items()}.
call(Name, Request, Items) ->
    try done(Name, Request, Items) of
        {ok, Response, Items1} -> {{ok, Response}, Items1};
        {error, Reason} when is_atom(Reason) -> {{error, Reason}, Items};
        _ -> {{crash, ~"answer"}, Items}
    catch
        Class:_:Stack -> {{crash, where(Class, Stack)}, Items}
    end.

where(Class, [{Module, Function, Arity, _} | _]) when is_integer(Arity) ->
    iolist_to_binary(io_lib:format("~s in ~s:~s/~b", [Class, Module, Function, Arity]));
where(Class, [{Module, Function, Args, _} | _]) when is_list(Args) ->
    iolist_to_binary(io_lib:format("~s in ~s:~s/~b", [Class, Module, Function, length(Args)]));
where(Class, _) ->
    atom_to_binary(Class).

done(name, _, Items) ->
    {ok, #{name => ~"fuin"}, Items};
done(supported_ciphersuites, _, Items) ->
    {ok, #{ciphersuites => ?SUITES}, Items};
done(create_group, Request, Items) ->
    #{group_id := GroupId, cipher_suite := SuiteId, identity := Identity} = Request,
    maybe
        {ok, Suite} ?= fuin_suite:find(SuiteId),
        {KeyPackage, Private} = fresh(Suite, Identity),
        {ok, Group} ?= fuin_group:create(Suite, GroupId, KeyPackage, Private, #{now => seconds()}),
        {Id, Items1} = added(entered(Group, Request, #{}), Items),
        {ok, #{state_id => Id}, Items1}
    end;
done(create_key_package, Request, Items) ->
    #{cipher_suite := SuiteId, identity := Identity} = Request,
    maybe
        {ok, Suite} ?= fuin_suite:find(SuiteId),
        {KeyPackage, Private} = fresh(Suite, Identity),
        Item = {transaction, #{key_package => KeyPackage, private => Private, psks => #{}}},
        {Id, Items1} = added(Item, Items),
        Response = #{
            transaction_id => Id,
            key_package => fuin_encode:message({key_package, KeyPackage})
        },
        {ok, Response, Items1}
    end;
done(join_group, Request, Items) ->
    #{transaction_id := Id, welcome := Bin} = Request,
    maybe
        {ok, #{key_package := KeyPackage, private := Private, psks := Psks}} ?=
            transaction(Id, Items),
        {ok, Welcome} ?= welcome(Bin),
        {ok, Opts} ?= with_tree(maps:get(ratchet_tree, Request, <<>>), #{psks => Psks}),
        {ok, Group} ?= fuin_group:join(Welcome, KeyPackage, Private, Opts),
        {StateId, Items1} = added(entered(Group, Request, Psks), freed(Id, Items)),
        {ok, epoch(StateId, Group), Items1}
    end;
done(state_auth, #{state_id := Id}, Items) ->
    maybe
        {ok, #{group := Group}} ?= state(Id, Items),
        {ok, #{state_auth_secret => fuin_group:authenticator(Group)}, Items}
    end;
done(export, Request, Items) ->
    #{state_id := Id, label := Label, context := Context, key_length := Length} = Request,
    maybe
        {ok, #{group := Group}} ?= state(Id, Items),
        {ok, #{exported_secret => fuin_group:export(Group, Label, Context, Length)}, Items}
    end;
done(protect, Request, Items) ->
    #{state_id := Id, authenticated_data := Aad, plaintext := Plaintext} = Request,
    maybe
        {ok, #{group := Group} = State} ?= state(Id, Items),
        {ok, Message, Group1} ?= fuin_group:seal(Group, Plaintext, #{aad => Aad}),
        Response = #{ciphertext => fuin_encode:message(Message)},
        {ok, Response, kept(Id, State#{group := Group1}, Items)}
    end;
done(unprotect, #{state_id := Id, ciphertext := Bin}, Items) ->
    maybe
        {ok, State} ?= state(Id, Items),
        {ok, Message} ?= fuin_decode:message(Bin),
        {ok, Epoch, Aad} ?= application_header(Message),
        {ok, Plaintext, State1} ?= opened(Epoch, Message, State),
        Response = #{authenticated_data => Aad, plaintext => Plaintext},
        {ok, Response, kept(Id, State1, Items)}
    end;
done(store_psk, Request, Items) ->
    #{state_or_transaction_id := Id, psk_id := PskId, psk_secret := Secret} = Request,
    maybe
        {ok, {Kind, #{psks := Psks} = Held}} ?= held(Id, Items),
        {ok, #{}, kept(Id, {Kind, Held#{psks := Psks#{PskId => Secret}}}, Items)}
    end;
done(add_proposal, #{state_id := Id, key_package := Bin}, Items) ->
    maybe
        {ok, State} ?= state(Id, Items),
        {ok, KeyPackage} ?= key_package(Bin),
        proposed(Id, State, {add, KeyPackage}, Items)
    end;
done(update_proposal, #{state_id := Id}, Items) ->
    maybe
        {ok, State} ?= state(Id, Items),
        proposed(Id, State, update, Items)
    end;
done(remove_proposal, #{state_id := Id, removed_id := Identity}, Items) ->
    maybe
        {ok, #{group := Group} = State} ?= state(Id, Items),
        {ok, Leaf} ?= leaf(Identity, Group),
        proposed(Id, State, {remove, Leaf}, Items)
    end;
done(external_psk_proposal, #{state_id := Id, psk_id := PskId}, Items) ->
    maybe
        {ok, State} ?= state(Id, Items),
        proposed(Id, State, {psk, PskId}, Items)
    end;
done(resumption_psk_proposal, #{state_id := Id, epoch_id := Epoch}, Items) ->
    maybe
        {ok, State} ?= state(Id, Items),
        proposed(Id, State, {resumption, Epoch}, Items)
    end;
done(group_context_extensions_proposal, #{state_id := Id} = Request, Items) ->
    maybe
        {ok, State} ?= state(Id, Items),
        proposed(Id, State, {extensions, extensions(Request)}, Items)
    end;
done(commit, #{state_id := Id} = Request, Items) ->
    maybe
        {ok, #{group := Group, wire := Wire, psks := Psks} = State} ?= state(Id, Items),
        Held = #{psks => Psks, now => seconds()},
        {ok, Group1} ?= taken(maps:get(by_reference, Request, []), Group, Held),
        {ok, Proposals} ?= described(maps:get(by_value, Request, []), Group1, []),
        External = maps:get(external_tree, Request, false),
        Opts = Held#{
            proposals => Proposals,
            path => maps:get(force_path, Request, false),
            ratchet_tree => not External,
            wire => Wire
        },
        {ok, #{commit := Commit, welcome := Welcome, dropped := []}, Group2} ?=
            committed(fuin_group:commit(Group1, Opts)),
        Response = #{
            commit => fuin_encode:message(Commit),
            welcome => optional(Welcome),
            ratchet_tree => next_tree(External, Group2)
        },
        {ok, Response, kept(Id, State#{group := Group2}, Items)}
    end;
done(handle_commit, #{state_id := Id, commit := Bin} = Request, Items) ->
    maybe
        {ok, #{group := Group, psks := Psks} = State} ?= state(Id, Items),
        Held = #{psks => Psks, now => seconds()},
        {ok, Group1} ?= taken(maps:get(proposal, Request, []), Group, Held),
        {ok, Message} ?= fuin_decode:message(Bin),
        {ok, Event, Group2} ?= fuin_group:handle(Group1, Message, Held),
        ok ?= commit(Event),
        {ok, epoch(Id, Group2), kept(Id, moved(State, Group2), Items)}
    end;
done(handle_pending_commit, #{state_id := Id}, Items) ->
    maybe
        {ok, #{group := Group} = State} ?= state(Id, Items),
        {ok, Group1} ?= fuin_group:merge(Group),
        {ok, epoch(Id, Group1), kept(Id, moved(State, Group1), Items)}
    end;
done(free, #{state_id := Id}, Items) ->
    {ok, #{}, freed(Id, Items)}.

proposed(Id, #{group := Group, wire := Wire} = State, Proposal, Items) ->
    maybe
        {ok, Message, Group1} ?=
            fuin_group:propose(Group, Proposal, #{now => seconds(), wire => Wire}),
        Response = #{proposal => fuin_encode:message(Message)},
        {ok, Response, kept(Id, State#{group := Group1}, Items)}
    end.

taken([], Group, _) ->
    {ok, Group};
taken([Bin | Rest], Group, Held) ->
    maybe
        {ok, Message} ?= fuin_decode:message(Bin),
        {ok, Group1} ?= proposal(fuin_group:handle(Group, Message, Held), Group),
        taken(Rest, Group1, Held)
    end.

proposal({ok, {proposal, _, _}, Group}, _) -> {ok, Group};
proposal({ok, _, _}, _) -> {error, message};
proposal({error, own}, Group) -> {ok, Group};
proposal({error, Reason}, _) -> {error, Reason}.

described([], _, Proposals) ->
    {ok, lists:reverse(Proposals)};
described([Description | Rest], Group, Proposals) ->
    maybe
        {ok, Proposal} ?= described(Description, Group),
        described(Rest, Group, [Proposal | Proposals])
    end.

described(#{proposal_type := ~"add", key_package := Bin}, _) ->
    maybe
        {ok, KeyPackage} ?= key_package(Bin),
        {ok, {add, KeyPackage}}
    end;
described(#{proposal_type := ~"remove", removed_id := Identity}, Group) ->
    maybe
        {ok, Leaf} ?= leaf(Identity, Group),
        {ok, {remove, Leaf}}
    end;
described(#{proposal_type := ~"externalPSK", psk_id := PskId}, _) ->
    {ok, {psk, PskId}};
described(#{proposal_type := ~"resumptionPSK", epoch_id := Epoch}, _) ->
    {ok, {resumption, Epoch}};
described(#{proposal_type := ~"groupContextExtensions"} = Description, _) ->
    {ok, {extensions, extensions(Description)}};
described(_, _) ->
    {error, unsupported}.

committed({ok, #{dropped := []}, _} = Committed) -> Committed;
committed({ok, _, _}) -> {error, dropped};
committed({error, Reason}) -> {error, Reason}.

commit({commit, _}) -> ok;
commit({removed, _}) -> {error, removed};
commit(_) -> {error, message}.

application({application, _, Plaintext}) -> {ok, Plaintext};
application(_) -> {error, message}.

application_header({private_message, #{epoch := Epoch, authenticated_data := Aad}}) ->
    {ok, Epoch, Aad};
application_header(_) ->
    {error, message}.

opened(Epoch, Message, #{group := Group, past := Past} = State) ->
    case fuin_group:epoch(Group) of
        Epoch ->
            maybe
                {ok, Plaintext, Group1} ?= opened(Group, Message),
                {ok, Plaintext, State#{group := Group1}}
            end;
        _ ->
            maybe
                {ok, Plaintext, Past1} ?= late(Past, Epoch, Message, []),
                {ok, Plaintext, State#{past := Past1}}
            end
    end.

opened(Group, Message) ->
    maybe
        {ok, Event, Group1} ?= fuin_group:handle(Group, Message, #{}),
        {ok, Plaintext} ?= application(Event),
        {ok, Plaintext, Group1}
    end.

late([], _, _, _) ->
    {error, epoch};
late([Group | Rest], Epoch, Message, Newer) ->
    case fuin_group:epoch(Group) of
        Epoch ->
            maybe
                {ok, Plaintext, Group1} ?= opened(Group, Message),
                {ok, Plaintext, lists:reverse(Newer, [Group1 | Rest])}
            end;
        _ ->
            late(Rest, Epoch, Message, [Group | Newer])
    end.

entered(Group, Request, Psks) ->
    {state, #{group => Group, past => [], wire => wire(Request), psks => Psks}}.

moved(#{group := Group, past := Past} = State, Next) ->
    State#{group := Next, past := lists:sublist([Group | Past], ?PAST)}.

epoch(Id, Group) ->
    #{state_id => Id, epoch_authenticator => fuin_group:authenticator(Group)}.

next_tree(false, _) ->
    <<>>;
next_tree(true, Group) ->
    {ok, Next} = fuin_group:merge(Group),
    fuin_encode:ratchet_tree(fuin_group:tree(Next)).

optional(undefined) -> <<>>;
optional(Message) -> fuin_encode:message(Message).

extensions(#{extensions := Extensions}) ->
    [{Type, Data} || #{extension_type := Type, extension_data := Data} <- Extensions];
extensions(_) ->
    [].

leaf(Identity, Group) ->
    Leaves = [
        Leaf
     || {Leaf, #{credential := {basic, Held}}} <- fuin_group:members(Group), Held =:= Identity
    ],
    case Leaves of
        [Leaf] -> {ok, Leaf};
        _ -> {error, not_a_member}
    end.

fresh(Suite, Identity) ->
    Now = seconds(),
    fuin_key_package:new(Suite, fuin_suite:key_pair(Suite), Identity, {Now - ?HOUR, Now + ?DAY}).

key_package(Bin) ->
    case fuin_decode:message(Bin) of
        {ok, {key_package, KeyPackage}} -> {ok, KeyPackage};
        {ok, _} -> {error, message};
        {error, Reason} -> {error, Reason}
    end.

welcome(Bin) ->
    case fuin_decode:message(Bin) of
        {ok, {welcome, Welcome}} -> {ok, Welcome};
        {ok, _} -> {error, message};
        {error, Reason} -> {error, Reason}
    end.

with_tree(<<>>, Opts) ->
    {ok, Opts};
with_tree(Bin, Opts) ->
    maybe
        {ok, Tree} ?= fuin_decode:ratchet_tree(Bin),
        {ok, Opts#{tree => Tree}}
    end.

wire(#{encrypt_handshake := true}) -> private_message;
wire(_) -> public_message.

seconds() ->
    erlang:system_time(second).

added(Item, #{next := Id, held := Held} = Items) ->
    {Id, Items#{next := Id + 1, held := Held#{Id => Item}}}.

kept(Id, {_, _} = Item, #{held := Held} = Items) ->
    Items#{held := Held#{Id := Item}};
kept(Id, State, Items) ->
    kept(Id, {state, State}, Items).

freed(Id, #{held := Held} = Items) ->
    Items#{held := maps:remove(Id, Held)}.

held(Id, #{held := Held}) ->
    case Held of
        #{Id := Item} -> {ok, Item};
        #{} -> {error, unknown_id}
    end.

state(Id, Items) ->
    case held(Id, Items) of
        {ok, {state, State}} -> {ok, State};
        _ -> {error, unknown_id}
    end.

transaction(Id, Items) ->
    case held(Id, Items) of
        {ok, {transaction, Transaction}} -> {ok, Transaction};
        _ -> {error, unknown_id}
    end.
