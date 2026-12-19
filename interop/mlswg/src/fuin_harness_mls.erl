-module(fuin_harness_mls).
-moduledoc """
What each call of the interop harness does with fuin. No process here: a call
takes the groups and key packages the harness holds and gives them back.

fuin refuses a message of another epoch and leaves late messages to the
caller. This caller keeps the group of the epoch before beside the current
one, and opens a late application message with the group of its epoch.

The runner says for each group whether its handshake is encrypted. A proposal
or a commit that comes the other way is refused, so that a run with the
handshake encrypted is one. A commit by someone who comes in with it is the
exception: it has no way to be encrypted.

fuin takes such a commit only when its caller says so, and leaves it to the
caller who may come in. This caller has no one to ask and takes them all.

A proposal from outside the group is always in the open, whatever the
handshake of the group. One who asks to be added is taken: again there is no
one to ask. An external signer here signs for a group it was only told of: it
reads the group, the epoch and its own place in the list from a GroupInfo it
does not check.

An answer never carries a secret, so the private keys the harness has room
for in the answer to one who asks to be added are left empty: the runner
keeps them and gives them to no one.

A failure is the atom fuin gave, and a crash is the name of the function it happened in.
""".

-export([new/0, call/3]).

-export_type([items/0, answer/0]).

-type state() :: #{
    group := fuin_group:t(),
    past := [fuin_group:t()],
    wire := wire(),
    psks := psks()
}.
-type wire() :: public_message | private_message.
-type transaction() :: #{
    key_package := fuin_wire:key_package(),
    private := fuin_key_package:private(),
    psks := psks()
}.
-type signer() :: #{suite := fuin_suite:t(), public := binary(), private := binary()}.
-type item() :: {state, state()} | {transaction, transaction()} | {signer, signer()}.
-type done() :: {ok, map(), items()} | {error, atom()}.
-type psks() :: #{binary() => binary()}.
-opaque items() :: #{next := pos_integer(), held := #{pos_integer() => item()}}.
-type answer() :: {ok, map()} | {error, atom()} | {crash, binary()}.

-define(SUITES, [1, 2, 3, 4, 5, 6, 7]).
-define(HOUR, 3600).
-define(DAY, 86400).
%% The nodes of the largest tree `fuin_group` takes unless told otherwise.
-define(MAX_NODES, 2 * 65536 - 1).

-spec new() -> items().
new() ->
    #{next => 1, held => #{}}.

-spec call(atom(), map(), items()) -> {answer(), items()}.
call(Name, Request, Items) ->
    try done(Name, Request, Items) of
        {ok, Response, Items1} -> {{ok, Response}, Items1};
        {error, Reason} -> {{error, Reason}, Items}
    catch
        Class:_:Stack -> {{crash, where(Class, Stack)}, Items}
    end.

where(Class, [{Module, Function, Arity, _} | _]) when is_integer(Arity) ->
    iolist_to_binary(io_lib:format("~s in ~s:~s/~b", [Class, Module, Function, Arity]));
where(Class, [{Module, Function, Args, _} | _]) when is_list(Args) ->
    iolist_to_binary(io_lib:format("~s in ~s:~s/~b", [Class, Module, Function, length(Args)]));
where(Class, _) ->
    atom_to_binary(Class).

-spec done(atom(), map(), items()) -> done().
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
    else
        {error, Reason} when is_atom(Reason) -> {error, Reason}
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
    else
        {error, Reason} when is_atom(Reason) -> {error, Reason}
    end;
done(join_group, Request, Items) ->
    #{transaction_id := Id, welcome := Bin} = Request,
    maybe
        {ok, #{key_package := KeyPackage, private := Private, psks := Psks}} ?=
            transaction(Id, Items),
        {ok, Welcome} ?= welcome(Bin),
        {ok, Opts} ?= with_tree(maps:get(ratchet_tree, Request, ~""), #{psks => Psks}),
        {ok, Group} ?= fuin_group:join(Welcome, KeyPackage, Private, Opts),
        {StateId, Items1} = added(entered(Group, Request, Psks), freed(Id, Items)),
        {ok, epoch(StateId, Group), Items1}
    else
        {error, Reason} when is_atom(Reason) -> {error, Reason}
    end;
done(group_info, #{state_id := Id} = Request, Items) ->
    maybe
        {ok, #{group := Group}} ?= state(Id, Items),
        External = maps:get(external_tree, Request, false),
        Message = fuin_group:group_info(Group, #{ratchet_tree => not External}),
        Tree =
            case External of
                true -> fuin_encode:ratchet_tree(fuin_group:tree(Group));
                false -> ~""
            end,
        {ok, #{group_info => fuin_encode:message(Message), ratchet_tree => Tree}, Items}
    else
        {error, Reason} when is_atom(Reason) -> {error, Reason}
    end;
done(external_join, #{group_info := Bin, identity := Identity} = Request, Items) ->
    Given = [
        {PskId, Secret}
     || #{psk_id := PskId, psk_secret := Secret} <- maps:get(psks, Request, [])
    ],
    Psks = maps:from_list(Given),
    maybe
        {ok, #{group_context := #{cipher_suite := SuiteId}} = GroupInfo} ?= group_info(Bin),
        {ok, Suite} ?= fuin_suite:find(SuiteId),
        {KeyPackage, Private} = fresh(Suite, Identity),
        {ok, Opts} ?= with_tree(maps:get(ratchet_tree, Request, ~""), #{psks => Psks}),
        {ok, Removes} ?=
            prior(maps:get(remove_prior, Request, false), Identity, GroupInfo, Opts),
        Proposals = Removes ++ [{psk, PskId} || {PskId, _} <- Given],
        {ok, Commit, Group} ?=
            fuin_group:enter(GroupInfo, KeyPackage, Private, Opts#{proposals => Proposals}),
        {StateId, Items1} = added(entered(Group, Request, Psks), Items),
        Response = (epoch(StateId, Group))#{commit => fuin_encode:message(Commit)},
        {ok, Response, Items1}
    else
        {error, Reason} when is_atom(Reason) -> {error, Reason}
    end;
done(state_auth, #{state_id := Id}, Items) ->
    maybe
        {ok, #{group := Group}} ?= state(Id, Items),
        {ok, #{state_auth_secret => fuin_group:authenticator(Group)}, Items}
    else
        {error, Reason} when is_atom(Reason) -> {error, Reason}
    end;
done(export, Request, Items) ->
    #{state_id := Id, label := Label, context := Context, key_length := Length} = Request,
    maybe
        {ok, #{group := Group}} ?= state(Id, Items),
        {ok, #{exported_secret => fuin_group:export(Group, Label, Context, Length)}, Items}
    else
        {error, Reason} when is_atom(Reason) -> {error, Reason}
    end;
done(protect, Request, Items) ->
    #{state_id := Id, authenticated_data := Aad, plaintext := Plaintext} = Request,
    maybe
        {ok, #{group := Group} = State} ?= state(Id, Items),
        {ok, Message, Group1} ?= fuin_group:seal(Group, Plaintext, #{aad => Aad}),
        Response = #{ciphertext => fuin_encode:message(Message)},
        {ok, Response, kept(Id, State#{group := Group1}, Items)}
    else
        {error, Reason} when is_atom(Reason) -> {error, Reason}
    end;
done(unprotect, #{state_id := Id, ciphertext := Bin}, Items) ->
    maybe
        {ok, State} ?= state(Id, Items),
        {ok, Message} ?= fuin_decode:message(Bin),
        {ok, Epoch, Aad} ?= application_header(Message),
        {ok, Plaintext, State1} ?= opened(Epoch, Message, State),
        Response = #{authenticated_data => Aad, plaintext => Plaintext},
        {ok, Response, kept(Id, State1, Items)}
    else
        {error, Reason} when is_atom(Reason) -> {error, Reason}
    end;
done(store_psk, Request, Items) ->
    #{state_or_transaction_id := Id, psk_id := PskId, psk_secret := Secret} = Request,
    maybe
        {ok, Item} ?= held(Id, Items),
        {ok, #{}, kept(Id, stored(Item, PskId, Secret), Items)}
    else
        {error, Reason} when is_atom(Reason) -> {error, Reason}
    end;
done(add_proposal, #{state_id := Id, key_package := Bin}, Items) ->
    maybe
        {ok, State} ?= state(Id, Items),
        {ok, KeyPackage} ?= key_package(Bin),
        proposed(Id, State, {add, KeyPackage}, Items)
    else
        {error, Reason} when is_atom(Reason) -> {error, Reason}
    end;
done(update_proposal, #{state_id := Id}, Items) ->
    maybe
        {ok, State} ?= state(Id, Items),
        proposed(Id, State, update, Items)
    else
        {error, Reason} when is_atom(Reason) -> {error, Reason}
    end;
done(remove_proposal, #{state_id := Id, removed_id := Identity}, Items) ->
    maybe
        {ok, #{group := Group} = State} ?= state(Id, Items),
        {ok, Leaf} ?= leaf(Identity, Group),
        proposed(Id, State, {remove, Leaf}, Items)
    else
        {error, Reason} when is_atom(Reason) -> {error, Reason}
    end;
done(external_psk_proposal, #{state_id := Id, psk_id := PskId}, Items) ->
    maybe
        {ok, State} ?= state(Id, Items),
        proposed(Id, State, {psk, PskId}, Items)
    else
        {error, Reason} when is_atom(Reason) -> {error, Reason}
    end;
done(resumption_psk_proposal, #{state_id := Id, epoch_id := Epoch}, Items) ->
    maybe
        {ok, State} ?= state(Id, Items),
        proposed(Id, State, {resumption, Epoch}, Items)
    else
        {error, Reason} when is_atom(Reason) -> {error, Reason}
    end;
done(group_context_extensions_proposal, #{state_id := Id} = Request, Items) ->
    maybe
        {ok, State} ?= state(Id, Items),
        proposed(Id, State, {extensions, extensions(Request)}, Items)
    else
        {error, Reason} when is_atom(Reason) -> {error, Reason}
    end;
done(new_member_add_proposal, #{group_info := Bin, identity := Identity}, Items) ->
    maybe
        {ok, #{group_context := Context}} ?= group_info(Bin),
        #{cipher_suite := SuiteId, group_id := GroupId, epoch := Epoch} = Context,
        {ok, Suite} ?= fuin_suite:find(SuiteId),
        {KeyPackage, Private} = fresh(Suite, Identity),
        Message = fuin_outside:ask(KeyPackage, Private, GroupId, Epoch),
        Item = {transaction, #{key_package => KeyPackage, private => Private, psks => #{}}},
        {Id, Items1} = added(Item, Items),
        {ok, #{transaction_id => Id, proposal => fuin_encode:message(Message)}, Items1}
    else
        {error, Reason} when is_atom(Reason) -> {error, Reason}
    end;
done(create_external_signer, #{cipher_suite := SuiteId, identity := Identity}, Items) ->
    maybe
        {ok, Suite} ?= fuin_suite:find(SuiteId),
        {Public, Private} = fuin_suite:key_pair(Suite),
        Sender = #{signature_key => Public, credential => {basic, Identity}},
        Signer = #{suite => Suite, public => Public, private => Private},
        {Id, Items1} = added({signer, Signer}, Items),
        {ok, #{signer_id => Id, external_sender => fuin_encode:external_sender(Sender)}, Items1}
    else
        {error, Reason} when is_atom(Reason) -> {error, Reason}
    end;
done(add_external_signer, #{state_id := Id, external_sender := Bin}, Items) ->
    maybe
        {ok, #{group := Group} = State} ?= state(Id, Items),
        {ok, Sender} ?= fuin_decode:external_sender(Bin),
        Senders = fuin_group:external_senders(Group),
        {group_info, #{group_context := #{extensions := Held}}} =
            fuin_group:group_info(Group, #{ratchet_tree => false}),
        Extensions =
            [Extension || {Type, _} = Extension <- Held, Type =/= 5] ++
                [{5, fuin_encode:external_senders(Senders ++ [Sender])}],
        {ok, #{proposal := Proposal}, Items1} ?=
            proposed(Id, State, {extensions, Extensions}, Items),
        {ok, #{proposal => Proposal, signer_index => length(Senders)}, Items1}
    else
        {error, Reason} when is_atom(Reason) -> {error, Reason}
    end;
done(external_signer_proposal, #{signer_id := Id, group_info := Bin} = Request, Items) ->
    maybe
        {ok, #{suite := Suite, public := Public, private := Private}} ?= signer(Id, Items),
        {ok, #{group_context := Context} = GroupInfo} ?= group_info(Bin),
        #{group_id := GroupId, epoch := Epoch, extensions := Extensions} = Context,
        {ok, Index} ?= listed(Public, Extensions),
        {ok, Opts} ?= with_tree(maps:get(ratchet_tree, Request, ~""), #{}),
        {ok, Proposal} ?= outside(maps:get(description, Request, #{}), GroupInfo, Opts),
        Message = fuin_outside:propose(Suite, Private, GroupId, Epoch, Index, Proposal),
        {ok, #{proposal => fuin_encode:message(Message)}, Items}
    else
        {error, Reason} when is_atom(Reason) -> {error, Reason}
    end;
done(commit, #{state_id := Id} = Request, Items) ->
    maybe
        {ok, #{group := Group, wire := Wire, psks := Psks} = State} ?= state(Id, Items),
        Held = #{psks => Psks, now => seconds()},
        {ok, Group1} ?= taken(maps:get(by_reference, Request, []), Group, Wire, Held),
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
    else
        {error, Reason} when is_atom(Reason) -> {error, Reason}
    end;
done(handle_commit, #{state_id := Id, commit := Bin} = Request, Items) ->
    maybe
        {ok, #{group := Group, wire := Wire, psks := Psks} = State} ?= state(Id, Items),
        Held = #{psks => Psks, now => seconds()},
        {ok, Group1} ?= taken(maps:get(proposal, Request, []), Group, Wire, Held),
        {ok, Message} ?= handshake(Bin, Wire),
        {ok, Event, Group2} ?= fuin_group:handle(Group1, Message, let_in(Message, Held)),
        ok ?= commit(Event),
        {ok, epoch(Id, Group2), kept(Id, moved(State#{group := Group1}, Group2), Items)}
    else
        {error, Reason} when is_atom(Reason) -> {error, Reason}
    end;
done(handle_pending_commit, #{state_id := Id}, Items) ->
    maybe
        {ok, #{group := Group} = State} ?= state(Id, Items),
        {ok, Group1} ?= fuin_group:merge(Group),
        Before = State#{group := fuin_group:discard(Group)},
        {ok, epoch(Id, Group1), kept(Id, moved(Before, Group1), Items)}
    else
        {error, Reason} when is_atom(Reason) -> {error, Reason}
    end;
done(free, #{state_id := Id}, Items) ->
    {ok, #{}, freed(Id, Items)}.

-spec proposed(pos_integer(), state(), fuin_group:proposal(), items()) -> done().
proposed(Id, #{group := Group, wire := Wire} = State, Proposal, Items) ->
    maybe
        {ok, Message, Group1} ?=
            fuin_group:propose(Group, Proposal, #{now => seconds(), wire => Wire}),
        Response = #{proposal => fuin_encode:message(Message)},
        {ok, Response, kept(Id, State#{group := Group1}, Items)}
    else
        {error, Reason} when is_atom(Reason) -> {error, Reason}
    end.

-spec taken([binary()], fuin_group:t(), wire(), fuin_group:handle_options()) ->
    {ok, fuin_group:t()} | {error, atom()}.
taken([], Group, _, _) ->
    {ok, Group};
taken([Bin | Rest], Group, Wire, Held) ->
    maybe
        {ok, Message} ?= handshake(Bin, Wire),
        {ok, Group1} ?=
            proposal(fuin_group:handle(Group, Message, Held#{new_member => true}), Group),
        taken(Rest, Group1, Wire, Held)
    else
        {error, Reason} when is_atom(Reason) -> {error, Reason}
    end.

-spec handshake(binary(), wire()) -> {ok, fuin_wire:message()} | {error, atom()}.
handshake(Bin, Wire) ->
    case fuin_decode:message(Bin) of
        {ok, {Wire, _} = Message} ->
            {ok, Message};
        {ok, {public_message, #{content := #{sender := Sender}}} = Message} when
            Sender =:= new_member_commit; Sender =:= new_member_proposal
        ->
            {ok, Message};
        {ok, {public_message, #{content := #{sender := {external, _}}}} = Message} ->
            {ok, Message};
        {ok, _} ->
            {error, wire};
        {error, Reason} ->
            {error, Reason}
    end.

%% Whoever comes in by a commit of their own is let in, in the place the
%% commit says: this client has no one to ask who may.
-spec let_in(fuin_wire:message(), fuin_group:handle_options()) -> fuin_group:handle_options().
let_in(Message, Held) ->
    case fuin_group:entering(Message) of
        {ok, _, undefined} -> Held#{external => join};
        {ok, _, Leaf} when is_integer(Leaf) -> Held#{external => {replace, Leaf}};
        _ -> Held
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
    else
        {error, Reason} when is_atom(Reason) -> {error, Reason}
    end.

described(#{proposal_type := ~"add", key_package := Bin}, _) ->
    maybe
        {ok, KeyPackage} ?= key_package(Bin),
        {ok, {add, KeyPackage}}
    else
        {error, Reason} when is_atom(Reason) -> {error, Reason}
    end;
described(#{proposal_type := ~"remove", removed_id := Identity}, Group) ->
    maybe
        {ok, Leaf} ?= leaf(Identity, Group),
        {ok, {remove, Leaf}}
    else
        {error, Reason} when is_atom(Reason) -> {error, Reason}
    end;
described(#{proposal_type := ~"externalPSK", psk_id := PskId}, _) ->
    {ok, {psk, PskId}};
described(#{proposal_type := ~"resumptionPSK", epoch_id := Epoch}, _) ->
    {ok, {resumption, Epoch}};
described(#{proposal_type := ~"groupContextExtensions"} = Description, _) ->
    {ok, {extensions, extensions(Description)}};
described(_, _) ->
    {error, unsupported}.

%% The place a signer has in the list of external senders of a group.
-spec listed(binary(), [fuin_wire:extension()]) -> {ok, fuin_wire:u32()} | {error, atom()}.
listed(Public, Extensions) ->
    maybe
        [Data] ?= [Data || {5, Data} <- Extensions],
        {ok, Senders} ?= fuin_decode:external_senders(Data),
        [Index] ?=
            [
                Index
             || {Index, #{signature_key := Key}} <- lists:enumerate(0, Senders), Key =:= Public
            ],
        {ok, Index}
    else
        {error, Reason} when is_atom(Reason) -> {error, Reason};
        _ -> {error, sender}
    end.

%% What an external signer proposes. It has no group, so the leaf of the one
%% to remove is read from the tree it was handed.
-spec outside(map(), fuin_wire:group_info(), fuin_group:enter_options()) ->
    {ok, fuin_outside:proposal()} | {error, atom()}.
outside(#{proposal_type := ~"remove", removed_id := Identity}, GroupInfo, Opts) ->
    maybe
        {ok, [Remove]} ?= prior(true, Identity, GroupInfo, Opts),
        {ok, Remove}
    else
        {error, Reason} when is_atom(Reason) -> {error, Reason}
    end;
outside(#{proposal_type := ~"add", key_package := Bin}, _, _) ->
    maybe
        {ok, KeyPackage} ?= key_package(Bin),
        {ok, {add, KeyPackage}}
    else
        {error, Reason} when is_atom(Reason) -> {error, Reason}
    end;
outside(#{proposal_type := ~"externalPSK", psk_id := PskId}, _, _) ->
    {ok, {psk, PskId}};
outside(#{proposal_type := ~"resumptionPSK", epoch_id := Epoch}, _, _) ->
    {ok, {resumption, Epoch}};
outside(#{proposal_type := ~"groupContextExtensions"} = Description, _, _) ->
    {ok, {extensions, extensions(Description)}};
outside(_, _, _) ->
    {error, unsupported}.

committed({ok, #{dropped := []}, _} = Committed) -> Committed;
committed({ok, _, _}) -> {error, dropped};
committed({error, Reason}) -> {error, Reason}.

commit({commit, _}) -> ok;
commit({entered, _, _}) -> ok;
commit({removed, _}) -> {error, removed};
commit(_) -> {error, message}.

application({application, _, Plaintext}) -> {ok, Plaintext};
application(_) -> {error, message}.

application_header({private_message, #{epoch := Epoch, authenticated_data := Aad}}) ->
    {ok, Epoch, Aad};
application_header(_) ->
    {error, message}.

-spec opened(fuin_wire:u64(), fuin_wire:message(), state()) ->
    {ok, binary(), state()} | {error, atom()}.
opened(Epoch, Message, #{group := Group, past := Past} = State) ->
    case fuin_group:epoch(Group) of
        Epoch ->
            maybe
                {ok, Plaintext, Group1} ?= opened(Group, Message),
                {ok, Plaintext, State#{group := Group1}}
            else
                {error, Reason} when is_atom(Reason) -> {error, Reason}
            end;
        _ ->
            maybe
                {ok, Plaintext, Past1} ?= late(Past, Epoch, Message, []),
                {ok, Plaintext, State#{past := Past1}}
            else
                {error, Reason} when is_atom(Reason) -> {error, Reason}
            end
    end.

opened(Group, Message) ->
    maybe
        {ok, Event, Group1} ?= fuin_group:handle(Group, Message, #{}),
        {ok, Plaintext} ?= application(Event),
        {ok, Plaintext, Group1}
    else
        {error, Reason} when is_atom(Reason) -> {error, Reason}
    end.

late([], _, _, _) ->
    {error, epoch};
late([Group | Rest], Epoch, Message, Newer) ->
    case fuin_group:epoch(Group) of
        Epoch ->
            maybe
                {ok, Plaintext, Group1} ?= opened(Group, Message),
                {ok, Plaintext, lists:reverse(Newer, [Group1 | Rest])}
            else
                {error, Reason} when is_atom(Reason) -> {error, Reason}
            end;
        _ ->
            late(Rest, Epoch, Message, [Group | Newer])
    end.

entered(Group, Request, Psks) ->
    {state, #{group => Group, past => [], wire => wire(Request), psks => Psks}}.

-spec stored(item(), binary(), binary()) -> item().
stored({state, #{psks := Psks} = State}, PskId, Secret) ->
    {state, State#{psks := Psks#{PskId => Secret}}};
stored({transaction, #{psks := Psks} = Transaction}, PskId, Secret) ->
    {transaction, Transaction#{psks := Psks#{PskId => Secret}}};
stored({signer, _} = Item, _, _) ->
    Item.

-spec moved(state(), fuin_group:t()) -> state().
moved(#{group := Group} = State, Next) ->
    State#{group := Next, past := [Group]}.

epoch(Id, Group) ->
    #{state_id => Id, epoch_authenticator => fuin_group:authenticator(Group)}.

next_tree(false, _) ->
    ~"";
next_tree(true, Group) ->
    {ok, Next} = fuin_group:merge(Group),
    fuin_encode:ratchet_tree(fuin_group:tree(Next)).

optional(undefined) -> ~"";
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

group_info(Bin) ->
    case fuin_decode:message(Bin) of
        {ok, {group_info, GroupInfo}} -> {ok, GroupInfo};
        {ok, _} -> {error, message};
        {error, Reason} -> {error, Reason}
    end.

%% The Remove for the leaf this identity has in the group, for whoever comes
%% in again in its place. `fuin_group:enter/4` checks the tree it is read
%% from.
-spec prior(boolean(), binary(), fuin_wire:group_info(), fuin_group:enter_options()) ->
    {ok, [{remove, fuin_wire:u32()}]} | {error, atom()}.
prior(false, _, _, _) ->
    {ok, []};
prior(true, Identity, #{extensions := Carried}, Opts) ->
    maybe
        {ok, Nodes} ?=
            case {Opts, [Data || {2, Data} <- Carried]} of
                {#{tree := Tree}, _} -> {ok, Tree};
                {_, [Data]} -> fuin_decode:ratchet_tree(Data, ?MAX_NODES);
                {_, _} -> {error, no_tree}
            end,
        [Leaf] ?=
            [
                Index div 2
             || {Index, {leaf, #{credential := {basic, Held}}}} <- lists:enumerate(0, Nodes),
                Held =:= Identity
            ],
        {ok, [{remove, Leaf}]}
    else
        {error, Reason} when is_atom(Reason) -> {error, Reason};
        _ -> {error, not_a_member}
    end.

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

with_tree(~"", Opts) ->
    {ok, Opts};
with_tree(Bin, Opts) ->
    maybe
        {ok, Tree} ?= fuin_decode:ratchet_tree(Bin),
        {ok, Opts#{tree => Tree}}
    else
        {error, Reason} when is_atom(Reason) -> {error, Reason}
    end.

wire(#{encrypt_handshake := true}) -> private_message;
wire(_) -> public_message.

seconds() ->
    erlang:system_time(second).

-spec added(item(), items()) -> {pos_integer(), items()}.
added(Item, #{next := Id, held := Held} = Items) ->
    {Id, Items#{next := Id + 1, held := Held#{Id => Item}}}.

-spec kept(pos_integer(), item() | state(), items()) -> items().
kept(Id, {_, _} = Item, #{held := Held} = Items) ->
    Items#{held := Held#{Id := Item}};
kept(Id, #{} = State, Items) ->
    kept(Id, {state, State}, Items).

-spec freed(pos_integer(), items()) -> items().
freed(Id, #{held := Held} = Items) ->
    Items#{held := maps:remove(Id, Held)}.

-spec held(pos_integer(), items()) -> {ok, item()} | {error, unknown_id}.
held(Id, #{held := Held}) ->
    case Held of
        #{Id := Item} -> {ok, Item};
        #{} -> {error, unknown_id}
    end.

-spec state(pos_integer(), items()) -> {ok, state()} | {error, unknown_id}.
state(Id, Items) ->
    case held(Id, Items) of
        {ok, {state, State}} -> {ok, State};
        _ -> {error, unknown_id}
    end.

-spec signer(pos_integer(), items()) -> {ok, signer()} | {error, unknown_id}.
signer(Id, Items) ->
    case held(Id, Items) of
        {ok, {signer, Signer}} -> {ok, Signer};
        _ -> {error, unknown_id}
    end.

-spec transaction(pos_integer(), items()) -> {ok, transaction()} | {error, unknown_id}.
transaction(Id, Items) ->
    case held(Id, Items) of
        {ok, {transaction, Transaction}} -> {ok, Transaction};
        _ -> {error, unknown_id}
    end.
