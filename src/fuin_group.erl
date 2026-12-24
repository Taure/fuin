-module(fuin_group).
-moduledoc """
A member's view of a group, RFC 9420 sections 11 and 12: creating a group,
joining one from a Welcome, proposals, commits and application messages.

There is no process here. A group is a term: every function takes one and
gives back the next. The term is a secret, see ADR 0002. It holds the member's
private keys and the secrets of the epoch, so keep it out of logs and crash
reports. A function that fails, fails with `badarg` and nothing else.

What it does:

- Add, Update, Remove, PreSharedKey and GroupContextExtensions proposals from
  members, by reference or inside a commit;
- commits with and without an update path, and the Welcome for new members;
- coming into a group by a commit of one's own, from a GroupInfo that a
  member gives out, and taking such a commit when the caller says so;
- external PSKs, and resumption PSKs of this group's own recent epochs;
- proposals from outside the group: from a sender the group lists in its
  `external_senders` extension, and, when the caller says so, an Add from
  someone who asks to be added. `fuin_outside` makes them;
- handshake messages as PublicMessage or PrivateMessage, application messages
  as PrivateMessage.

What it refuses: ReInit, branching, and a group context extension that is
not one RFC 9420 defines.

What is left to the caller:

- whether the identity in a credential is who it says it is. `members/1`
  gives the credentials to check, after joining and after every commit, and
  `proposals/1` those that wait, before a commit made here takes them. A
  certificate is never opened here: that the first one of an X.509
  credential holds the signature key of its leaf is part of that check;
- the time. The lifetime of a key package is only checked by a call that is
  given `now`;
- the order of messages. A message of another epoch is refused, not kept;
- one owner for a group term. Two copies that both send reuse a key.

A commit made here is not applied at once. `commit/2` gives back the group
still in its epoch, with the next one staged, and `merge/1` moves to it when
the delivery service has taken the commit. If another commit arrives first,
`handle/3` applies that one and drops what was staged.

Every function that gives back a group gives back the one to go on with. The
one that went in has keys that are now used: sending from it again uses a key
and a nonce twice.
""".

-export([
    create/5,
    join/4,
    enter/4,
    group_info/2,
    entering/1,
    handle/3,
    propose/3,
    commit/2,
    merge/1,
    discard/1,
    seal/3,
    id/1,
    epoch/1,
    me/1,
    members/1,
    proposals/1,
    external_senders/1,
    tree/1,
    authenticator/1,
    export/4
]).

-export_type([
    t/0,
    create_options/0,
    join_options/0,
    enter_options/0,
    info_options/0,
    handle_options/0,
    propose_options/0,
    commit_options/0,
    seal_options/0,
    proposal/0,
    proposer/0,
    event/0,
    reason/0
]).

-define(MAX_LEAVES, 65536).
-define(MAX_PROPOSALS, 1024).
-define(KEPT_EPOCHS, 4).

-type held() :: #{
    init := binary(),
    external => binary(),
    sender_data := binary(),
    exporter := binary(),
    membership := binary(),
    authentication := binary()
}.

-type pending() :: {Ref :: binary(), proposer(), fuin_wire:proposal()}.

-type limits() :: #{leaves := pos_integer(), proposals := pos_integer(), epochs := pos_integer()}.

-doc """
A member's view of a group. A secret, see ADR 0002. Every function that
changes it gives back the one to go on with.
""".
-opaque t() :: #{
    suite := fuin_suite:t(),
    context := fuin_wire:group_context(),
    tree := fuin_tree:t(),
    me := fuin_wire:u32(),
    signature_key := binary(),
    keys := fuin_treekem:keys(),
    secrets := held(),
    ratchets := fuin_secret_tree:t(),
    interim := binary(),
    tag := binary(),
    pending := [pending()],
    updates := #{binary() => binary()},
    resumption := [{fuin_wire:u64(), binary()}],
    arrived := #{fuin_wire:u32() => fuin_wire:u64()},
    staged := undefined | t(),
    limits := limits()
}.

-doc """
- `extensions`: the extensions of the group context;
- `now`: seconds since 1970, to hold the lifetime of the key package against;
- `max_leaves`, `max_proposals`, `kept_epochs`: how large the tree may get,
  how many proposals an epoch may hold, and how many epochs, the current one
  among them, a resumption PSK may come from.

Each limit is a positive integer, and `max_leaves` is at most 2^32. The
members of a group should hold to the same limits: a commit that one of them
refuses as too large, the others move on with.
""".
-type create_options() :: #{
    extensions => [fuin_wire:extension()],
    now => fuin_wire:u64(),
    max_leaves => pos_integer(),
    max_proposals => pos_integer(),
    kept_epochs => pos_integer()
}.

-doc """
- `psks`: the external PSKs the caller holds, by id;
- `tree`: the ratchet tree, when the Welcome does not carry it;
- `max_leaves`, `max_proposals`, `kept_epochs`: as for `create/5`.

There is no `now`, and one given is `badarg`: the lifetime of a key package
is held against the time where the key package is taken, and a member's leaf
stays long after.
""".
-type join_options() :: #{
    psks => #{binary() => binary()},
    tree => fuin_wire:ratchet_tree(),
    max_leaves => pos_integer(),
    max_proposals => pos_integer(),
    kept_epochs => pos_integer()
}.

-doc """
- `proposals`: what the commit holds besides the way in: `{psk, Id}` for an
  external PSK, and at most one `{remove, Leaf}`, for the leaf this member had
  before;
- `psks`: the external PSKs the caller holds, by id;
- `tree`: the ratchet tree, when the GroupInfo does not carry it;
- `aad`: data that is authenticated and sent in the clear;
- `max_leaves`, `max_proposals`, `kept_epochs`: as for `create/5`.

There is no `now` here either, for the same reason as in `join/4`.
""".
-type enter_options() :: #{
    proposals => [{psk, Id :: binary()} | {remove, Leaf :: fuin_wire:u32()}],
    psks => #{binary() => binary()},
    tree => fuin_wire:ratchet_tree(),
    aad => binary(),
    max_leaves => pos_integer(),
    max_proposals => pos_integer(),
    kept_epochs => pos_integer()
}.

-doc "`ratchet_tree`: `false` leaves the tree out of the GroupInfo.".
-type info_options() :: #{ratchet_tree => boolean()}.

-doc """
- `psks`: the external PSKs the caller holds, by id;
- `now`: seconds since 1970, to hold the lifetime of a key package that a
  commit adds against;
- `external`: what a commit from someone who comes in with it may do, see
  `enter/4`. `join` lets them in if they replace no one, and
  `{replace, Leaf}` if they replace that leaf and no other. Without it, or
  with `false`, such a commit is refused. Who may come in, and in whose
  place, is for the caller to decide before the call: `entering/1` gives the
  leaf node to judge and the leaf it would replace;
- `new_member`: `true` takes an Add proposal that someone outside the group
  sent for itself. Without it such a proposal is refused: anyone who knows
  the group and its epoch can send one, and each that is taken waits with the
  others until a commit. A commit made here carries such an Add itself, so
  a member that refused the request, or never got it, follows that commit
  all the same. Another implementation may name it by its reference, and
  then a member that refused it cannot follow: members that share a group
  with such an implementation take these by one rule. Whether the one who asks may come in is
  judged before committing, with `leave`, not here.
""".
-type handle_options() :: #{
    psks => #{binary() => binary()},
    now => fuin_wire:u64(),
    external => false | join | {replace, Leaf :: fuin_wire:u32()},
    new_member => boolean()
}.

-doc """
- `now`: seconds since 1970, to hold the lifetime of a key package that is
  proposed against;
- `wire`: how the proposal is sent, `private_message` unless said;
- `padding` and `aad` as for `seal/3`.
""".
-type propose_options() :: #{
    now => fuin_wire:u64(),
    wire => fuin_wire:wire_format(),
    padding => 0..65535,
    aad => binary()
}.

-doc """
- `proposals`: proposals to put in the commit itself;
- `leave`: references of proposals that wait and that the commit is to leave
  out, as the caller does with an Add or an Update whose credential it does
  not take: `proposals/1` shows what waits. They come back in `dropped`;
- `path`: `false` leaves the update path out where the proposals allow it;
- `ratchet_tree`: `false` leaves the tree out of the Welcome;
- `psks` and `now` as for `handle/3`, `wire`, `padding` and `aad` as for
  `propose/3`.
""".
-type commit_options() :: #{
    proposals => [proposal()],
    leave => [Ref :: binary()],
    path => boolean(),
    ratchet_tree => boolean(),
    psks => #{binary() => binary()},
    now => fuin_wire:u64(),
    wire => fuin_wire:wire_format(),
    padding => 0..65535,
    aad => binary()
}.

-doc "`padding`: bytes of zeros to hide the length. `aad`: data that is authenticated and sent in the clear.".
-type seal_options() :: #{padding => 0..65535, aad => binary()}.

-doc """
A proposal to make. `update` gives this member a new leaf key and can only be
proposed, not put in one's own commit. `{psk, Id}` is an external PSK,
`{resumption, Epoch}` the resumption PSK of an epoch of this group: one of
the epochs this member keeps, and none from before the newest of the members
came in, who does not hold it. Members a commit removes do not count: it may
name one from before members came in if it removes all of them, and one the
caller names needs the Removes the caller names. A proposal on its own counts
every member. A commit made here names no resumption PSK when it adds a
member.
""".
-type proposal() ::
    {add, fuin_wire:key_package()}
    | update
    | {remove, Leaf :: fuin_wire:u32()}
    | {psk, Id :: binary()}
    | {resumption, Epoch :: fuin_wire:u64()}
    | {extensions, [fuin_wire:extension()]}.

-doc """
Who sent a proposal: a member by its leaf, an external sender by its place in
the `external_senders` extension of the group, counted from 0, or
`new_member`, someone outside who asks to be added.
""".
-type proposer() :: fuin_wire:u32() | {external, Index :: fuin_wire:u32()} | new_member.

-doc """
What a message was. `{entered, Leaf, Replaced}` is a commit by someone who
came in with it and now has that leaf, and `Replaced` the leaf it removed, if
it removed one: look both up with `members/1`, in the group that comes back
and in the one that went in.

After `{removed, By}` the group that comes back is the old one: it can still
open late messages of its epoch and nothing else. A member who is removed
cannot check the commit past its signature and its proposals, so `removed` is
what a member of the group claimed, or someone who came in by the commit and
whose leaf `By` then is, and stands only if the group goes on without this
member.
""".
-type event() ::
    {application, Sender :: fuin_wire:u32(), Data :: binary()}
    | {proposal, Sender :: proposer(), Ref :: binary()}
    | {commit, Sender :: fuin_wire:u32()}
    | {entered, Leaf :: fuin_wire:u32(), Replaced :: fuin_wire:u32() | undefined}
    | {removed, By :: fuin_wire:u32()}.

-doc "Why a call refused what it was given. The Errors guide says what each means.".
-type reason() ::
    message
    | sender
    | own
    | epoch
    | membership_tag
    | signature
    | application
    | decrypt
    | malformed
    | used
    | too_far
    | too_many
    | unknown_proposal
    | unsupported
    | proposals
    | psk
    | path
    | too_large
    | duplicate_key
    | invalid_key
    | signature_key
    | credential
    | capabilities
    | extensions
    | source
    | lifetime
    | version
    | cipher_suite
    | leaf
    | parent_hash
    | no_key
    | path_secret
    | confirmation_tag
    | not_for_me
    | no_tree
    | invalid_tree
    | unmerged_leaves
    | tree_hash
    | signer
    | external_pub
    | not_a_member
    | staged
    | nothing.

-doc """
A group of one: the owner of the key package. The key package is not
published, it only gives the group its first leaf.
""".
-spec create(
    fuin_suite:t(),
    GroupId :: binary(),
    fuin_wire:key_package(),
    fuin_key_package:private(),
    create_options()
) -> {ok, t()} | {error, reason()}.
create(Suite, GroupId, KeyPackage, Private, Opts) ->
    try
        true = known(Opts, [extensions, now, max_leaves, max_proposals, kept_epochs]),
        #{id := Id} = Suite,
        true = is_binary(GroupId),
        #{leaf_node := Leaf} = KeyPackage,
        #{encryption := EncryptionKey, signature := SignatureKey} = Private,
        Extensions = maps:get(extensions, Opts, []),
        Tree = fuin_tree:new(Leaf),
        Context = #{
            version => 1,
            cipher_suite => Id,
            group_id => GroupId,
            epoch => 0,
            tree_hash => fuin_tree:hash(Suite, Tree),
            confirmed_transcript_hash => <<>>,
            extensions => Extensions
        },
        maybe
            {ok, Rules} ?= rules(Extensions, maps:get(now, Opts, undefined)),
            ok ?= fuin_key_package:check(Suite, KeyPackage, Rules),
            ok ?= owned(Suite, Leaf, EncryptionKey, SignatureKey),
            Random = crypto:strong_rand_bytes(fuin_suite:nh(Suite)),
            Secrets = fuin_key_schedule:epoch(
                Suite,
                Random,
                fuin_key_schedule:psk_secret(Suite, []),
                fuin_encode:group_context(Context)
            ),
            #{confirmation := Key} = Secrets,
            Tag = fuin_key_schedule:confirmation_tag(Suite, Key, <<>>),
            {ok,
                started(
                    Suite,
                    Context,
                    Tree,
                    0,
                    SignatureKey,
                    #{0 => EncryptionKey},
                    Secrets,
                    Tag,
                    [],
                    limits(Opts)
                )}
        else
            {error, Reason} -> {error, Reason}
        end
    catch
        error:_ -> error(badarg)
    end.

-doc """
Joins the group a Welcome is for, as the owner of one of the key packages it
was made for, section 12.4.3.1. Everything the Welcome and the tree say is
checked before the group comes back: the signature of the GroupInfo, the tree
against the tree hash, every leaf and parent of the tree, the path secret
against the tree, and the confirmation tag.

A key package is public, so anyone can make a Welcome that gets as far as the
check of the tree, which costs time in step with its size. `max_leaves` is
what bounds that: set it to what the application expects of a group.
""".
-spec join(
    fuin_wire:welcome(), fuin_wire:key_package(), fuin_key_package:private(), join_options()
) -> {ok, t()} | {error, reason()}.
join(Welcome, KeyPackage, Private, Opts) ->
    try
        true = known(Opts, [psks, tree, max_leaves, max_proposals, kept_epochs]),
        #{cipher_suite := Id, leaf_node := Leaf} = KeyPackage,
        #{init := InitKey, encryption := EncryptionKey, signature := SignatureKey} = Private,
        Limits = #{leaves := MaxLeaves} = limits(Opts),
        maybe
            {ok, Suite} ?= fuin_suite:find(Id),
            ok ?= owned(Suite, Leaf, EncryptionKey, SignatureKey),
            {ok, #{joiner_secret := Joiner, path_secret := PathSecret, psks := Ids}} ?=
                fuin_welcome:open(Suite, Welcome, KeyPackage, InitKey),
            {ok, Psks} ?= looked_up(Suite, none, Ids, maps:get(psks, Opts, #{})),
            PskSecret = fuin_key_schedule:psk_secret(Suite, Psks),
            {ok, GroupInfo} ?= fuin_welcome:info(Suite, Welcome, Joiner, PskSecret),
            #{
                group_context := Context,
                extensions := Carried,
                confirmation_tag := Tag,
                signer := Signer
            } = GroupInfo,
            #{
                cipher_suite := Named,
                group_id := GroupId,
                tree_hash := TreeHash,
                confirmed_transcript_hash := Confirmed,
                extensions := Extensions
            } = Context,
            ok ?= check(Named =:= Id, cipher_suite),
            {ok, Rules} ?= rules(Extensions, undefined),
            {ok, Nodes} ?= carried(Carried, Opts, MaxLeaves),
            {ok, Tree} ?= fuin_tree:from_nodes(Nodes, MaxLeaves),
            {ok, #{signature_key := SignerKey}} ?= member(Tree, Signer, signer),
            ok ?= check(fuin_suite:encoded(Suite, SignerKey), signature_key),
            ok ?= check(fuin_welcome:verify(Suite, SignerKey, GroupInfo), signature),
            ok ?= check(fuin_suite:equal(fuin_tree:hash(Suite, Tree), TreeHash), tree_hash),
            ok ?= fuin_tree:validate(Suite, Tree, GroupId),
            ok ?= suited(Suite, Rules, fuin_tree:members(Tree)),
            ok ?= fuin_leaf_node:typed(staying(Tree, [])),
            {ok, Me} ?= found(fuin_tree:members(Tree), Leaf),
            {ok, Keys} ?= shared(Suite, Tree, #{2 * Me => EncryptionKey}, Me, Signer, PathSecret),
            Secrets = fuin_key_schedule:epoch(
                Suite, Joiner, PskSecret, fuin_encode:group_context(Context)
            ),
            #{confirmation := Key} = Secrets,
            ok ?=
                check(
                    fuin_key_schedule:check_confirmation_tag(Suite, Key, Confirmed, Tag),
                    confirmation_tag
                ),
            {ok, started(Suite, Context, Tree, Me, SignatureKey, Keys, Secrets, Tag, [], Limits)}
        else
            {error, unsupported} -> {error, cipher_suite};
            {error, Reason} -> {error, Reason}
        end
    catch
        error:_ -> error(badarg)
    end.

-doc """
Comes into a group from its GroupInfo, by a commit of this member's own,
section 12.4.3.2: no member has to add it. The key package is not published,
it only gives the member its leaf. The signature of the GroupInfo, the tree
against the tree hash and every leaf and parent of the tree are checked as
for `join/4`. The confirmation tag cannot be: the group refuses the commit if
the GroupInfo was not that of its current epoch.

The group that comes back is in the epoch the commit begins. Send nothing
with it before the delivery service has taken the commit: a GroupInfo of an
epoch that is over gives an epoch that only those who were members then can
read, and no group. If the commit is not taken, drop the group and start over
from a newer GroupInfo. The commit is not for `handle/3` here: this member is
past it.

A member who lost its state gets back in this way, with a `{remove, Leaf}` for
the leaf it had. The key package then needs a signature key other than that
leaf's only if the leaf stays.
""".
-spec enter(
    fuin_wire:group_info(), fuin_wire:key_package(), fuin_key_package:private(), enter_options()
) -> {ok, fuin_wire:message(), t()} | {error, reason()}.
enter(GroupInfo, KeyPackage, Private, Opts) ->
    try
        true = known(Opts, [proposals, psks, tree, aad, max_leaves, max_proposals, kept_epochs]),
        #{cipher_suite := Id, leaf_node := Leaf} = KeyPackage,
        #{encryption := EncryptionKey, signature := SignatureKey} = Private,
        Limits = #{leaves := MaxLeaves, proposals := MaxProposals} = limits(Opts),
        Specs = maps:get(proposals, Opts, []),
        Removes = [Index || {remove, Index} <- Specs],
        Names = [Name || {psk, Name} <- Specs, is_binary(Name)],
        true = length(Specs) =:= length(Removes) + length(Names) andalso length(Removes) =< 1,
        #{group_context := Context, extensions := Carried, signer := Signer} = GroupInfo,
        #{
            cipher_suite := Named,
            group_id := GroupId,
            epoch := Epoch,
            tree_hash := TreeHash,
            extensions := Extensions
        } = Context,
        maybe
            {ok, Suite} ?= fuin_suite:find(Id),
            ok ?= check(Named =:= Id, cipher_suite),
            ok ?= check(Epoch < 16#FFFFFFFFFFFFFFFF, epoch),
            ok ?= owned(Suite, Leaf, EncryptionKey, SignatureKey),
            ok ?= check(length(Specs) < MaxProposals, too_many),
            {ok, Rules} ?= rules(Extensions, undefined),
            {ok, Nodes} ?= carried(Carried, Opts, MaxLeaves),
            {ok, Tree} ?= fuin_tree:from_nodes(Nodes, MaxLeaves),
            {ok, #{signature_key := SignerKey}} ?= member(Tree, Signer, signer),
            ok ?= check(fuin_suite:encoded(Suite, SignerKey), signature_key),
            ok ?= check(fuin_welcome:verify(Suite, SignerKey, GroupInfo), signature),
            ok ?= check(fuin_suite:equal(fuin_tree:hash(Suite, Tree), TreeHash), tree_hash),
            ok ?= fuin_tree:validate(Suite, Tree, GroupId),
            ok ?= suited(Suite, Rules, fuin_tree:members(Tree)),
            {ok, ExternalPub} ?= external_pub(Suite, Carried),
            ok ?= fuin_leaf_node:suits(Suite, Leaf, key_package, Rules),
            {ok, Me, Tree1} ?= seated(Tree, Removes, Leaf, MaxLeaves),
            ok ?= fuin_leaf_node:typed([Leaf | staying(Tree1, [])]),
            Ids = [
                {external, Name, crypto:strong_rand_bytes(fuin_suite:nh(Suite))}
             || Name <- Names
            ],
            ok ?= check(not repeated(Names), proposals),
            {ok, Psks} ?= looked_up(Suite, none, Ids, maps:get(psks, Opts, #{})),
            {ok, KemOutput, Init} ?= fuin_key_schedule:init_to(Suite, ExternalPub),
            Next = fuin_treekem:encap(
                Suite,
                Tree1,
                #{},
                Me,
                Leaf,
                SignatureKey,
                provisional(Context, Extensions, <<>>),
                []
            ),
            Proposals =
                [{proposal, {external_init, KemOutput}}] ++
                    [{proposal, {remove, Index}} || Index <- Removes] ++
                    [{proposal, {psk, PskId}} || PskId <- Ids],
            {Message, Group} = come_in(
                Suite, GroupInfo, SignatureKey, Me, Init, Next, Proposals, Psks, Limits, Opts
            ),
            {ok, Message, Group}
        else
            {error, unsupported} -> {error, cipher_suite};
            {error, Reason} -> {error, Reason}
        end
    catch
        error:_ -> error(badarg)
    end.

%% The public key of the group that an init secret is sent to, section 8.3.
external_pub(Suite, Carried) ->
    maybe
        [Data] ?= [Data || {4, Data} <- Carried],
        {ok, Key, <<>>} ?= fuin_codec:decode_vec(Data),
        true ?= fuin_hpke:valid(Suite, Key),
        {ok, binary:copy(Key)}
    else
        _ -> {error, external_pub}
    end.

%% The tree once the leaf that is replaced is out and there is room for the
%% leaf that comes in, with the place it gets: the leftmost blank one, as an
%% Add would give it. The leaf has a signature key no member has who stays.
-spec seated(fuin_tree:t(), [fuin_wire:u32()], fuin_wire:leaf_node(), pos_integer()) ->
    {ok, fuin_wire:u32(), fuin_tree:t()} | {error, proposals | too_large | duplicate_key}.
seated(Tree, Removes, #{signature_key := Key}, MaxLeaves) ->
    maybe
        {ok, Tree1} ?= removed(Tree, Removes),
        {Index, Tree2} = fuin_tree:seat(Tree1),
        ok ?= check(fuin_tree:leaves(Tree2) =< MaxLeaves, too_large),
        Taken = [Held || {_, #{signature_key := Held}} <- fuin_tree:members(Tree2), Held =:= Key],
        ok ?= check(Taken =:= [], duplicate_key),
        {ok, Index, Tree2}
    else
        {error, Reason} -> {error, Reason}
    end.

%% The commit of someone who comes in with it, and the group it leaves them
%% in. The interim transcript hash of the epoch that ends is the one the
%% GroupInfo gives: it holds the confirmed hash and the tag.
-spec come_in(
    fuin_suite:t(),
    fuin_wire:group_info(),
    binary(),
    fuin_wire:u32(),
    binary(),
    fuin_treekem:sent(),
    [fuin_wire:proposal_or_ref()],
    [{fuin_wire:psk_id(), binary()}],
    limits(),
    enter_options()
) -> {fuin_wire:message(), t()}.
come_in(Suite, GroupInfo, SignatureKey, Me, Init, Next, Proposals, Psks, Limits, Opts) ->
    #{group_context := Context, confirmation_tag := Before} = GroupInfo,
    #{group_id := GroupId, epoch := Epoch, confirmed_transcript_hash := Ended} = Context,
    #{path := Path, tree := Tree, keys := Keys} = Next,
    Unconfirmed =
        #{auth := Auth} = fuin_framing:sign(
            Suite,
            SignatureKey,
            public_message,
            #{
                group_id => GroupId,
                epoch => Epoch,
                sender => new_member_commit,
                authenticated_data => maps:get(aad, Opts, <<>>),
                content => {commit, #{proposals => Proposals, path => Path}}
            },
            Context
        ),
    Interim = fuin_transcript:interim(Suite, Ended, Before),
    {Entered, _, _, Secrets} = schedule(Suite, Interim, Init, Unconfirmed, Next, Psks),
    #{confirmed_transcript_hash := Confirmed} = Entered,
    #{confirmation := Key} = Secrets,
    Tag = fuin_key_schedule:confirmation_tag(Suite, Key, Confirmed),
    Message = fuin_framing:public(
        Suite, <<>>, Unconfirmed#{auth := Auth#{confirmation_tag := Tag}}, Context
    ),
    {
        {public_message, Message},
        started(Suite, Entered, Tree, Me, SignatureKey, Keys, Secrets, Tag, [], Limits)
    }.

-doc """
The GroupInfo of the epoch the group is in, signed by this member: what
someone needs to come in by `enter/4`. It holds the key an init secret is
sent to and, unless `ratchet_tree` is `false`, the tree.

Whoever has it can come into the group, and members who take such commits
decide whom they take: see `t:handle_options/0`. It is good for this epoch
only. A group kept from before fuin did this has nothing to give out until
its next epoch, and fails with `badarg`.
""".
-spec group_info(t(), info_options()) -> fuin_wire:message().
group_info(Group, Opts) ->
    try
        true = known(Opts, [ratchet_tree]),
        #{suite := Suite, secrets := #{external := External}} = Group,
        {Public, _} = fuin_key_schedule:external_key_pair(Suite, External),
        {group_info, signed_info(Group, [{4, fuin_codec:encode_vec(Public)}], Opts)}
    catch
        error:_ -> error(badarg)
    end.

%% The GroupInfo of a group, with its tree before the other extensions unless
%% the caller keeps it out.
-spec signed_info(t(), [fuin_wire:extension()], info_options() | commit_options()) ->
    fuin_wire:group_info().
signed_info(Group, Others, Opts) ->
    #{
        suite := Suite,
        context := Context,
        tree := Tree,
        me := Me,
        signature_key := SignatureKey,
        tag := Tag
    } = Group,
    Carried =
        case maps:get(ratchet_tree, Opts, true) of
            true -> [{2, fuin_encode:ratchet_tree(fuin_tree:to_nodes(Tree))}];
            false -> []
        end,
    fuin_welcome:sign(Suite, SignatureKey, #{
        group_context => Context,
        extensions => Carried ++ Others,
        confirmation_tag => Tag,
        signer => Me,
        signature => <<>>
    }).

%% Both private keys are the ones the leaf names. A signature key that is not
%% would make a member nobody can hear.
owned(Suite, #{encryption_key := Public, signature_key := Verifier}, Private, SignatureKey) ->
    Probe = ~"fuin",
    check(
        fuin_hpke:public(Suite, Private) =:= Public andalso
            fuin_suite:verify(Suite, Verifier, Probe, fuin_suite:sign(Suite, SignatureKey, Probe)),
        not_for_me
    ).

known(Opts, Keys) ->
    maps:keys(Opts) -- Keys =:= [].

carried(Carried, Opts, MaxLeaves) ->
    case {Opts, [Data || {2, Data} <- Carried]} of
        {#{tree := Nodes}, _} -> {ok, Nodes};
        {_, [Data]} -> fuin_decode:ratchet_tree(Data, 2 * MaxLeaves - 1);
        {_, _} -> {error, no_tree}
    end.

member(Tree, Leaf, Reason) ->
    case fuin_tree:member(Tree, Leaf) of
        {ok, Node} -> {ok, Node};
        {error, no_member} -> {error, Reason}
    end.

%% The leaf nodes of the members, without those at the leaves given.
staying(Tree, Without) ->
    [Leaf || {Index, Leaf} <- fuin_tree:members(Tree), not lists:member(Index, Without)].

suited(_, _, []) ->
    ok;
suited(Suite, Rules, [{_, Leaf} | Rest]) ->
    case fuin_leaf_node:suits(Suite, Leaf, tree, Rules) of
        ok -> suited(Suite, Rules, Rest);
        {error, Reason} -> {error, Reason}
    end.

found([], _) -> {error, not_a_member};
found([{Index, Leaf} | _], Leaf) -> {ok, Index};
found([_ | Rest], Leaf) -> found(Rest, Leaf).

shared(_, _, Keys, _, _, undefined) ->
    {ok, Keys};
shared(Suite, Tree, Keys, Me, Signer, PathSecret) ->
    fuin_treekem:join(Suite, Tree, Keys, Me, Signer, PathSecret).

-spec limits(create_options() | join_options() | enter_options()) -> limits().
limits(Opts) ->
    Leaves = maps:get(max_leaves, Opts, ?MAX_LEAVES),
    Proposals = maps:get(max_proposals, Opts, ?MAX_PROPOSALS),
    Epochs = maps:get(kept_epochs, Opts, ?KEPT_EPOCHS),
    true = is_integer(Leaves) andalso Leaves > 0 andalso Leaves =< 1 bsl 32,
    true = is_integer(Proposals) andalso Proposals > 0,
    true = is_integer(Epochs) andalso Epochs > 0,
    #{leaves => Leaves, proposals => Proposals, epochs => Epochs}.

%% The state of an epoch that begins. The encryption secret goes into the
%% secret tree and nowhere else, and what the epoch has no more use for is not
%% kept.
-spec started(
    fuin_suite:t(),
    fuin_wire:group_context(),
    fuin_tree:t(),
    fuin_wire:u32(),
    binary(),
    fuin_treekem:keys(),
    fuin_key_schedule:epoch(),
    binary(),
    [{fuin_wire:u64(), binary()}],
    limits()
) -> t().
started(Suite, Context, Tree, Me, SignatureKey, Keys, Secrets, Tag, Earlier, Limits) ->
    #{epoch := Epoch, confirmed_transcript_hash := Confirmed} = Context,
    #{
        init := Init,
        external := External,
        sender_data := SenderData,
        encryption := Encryption,
        exporter := Exporter,
        membership := Membership,
        resumption := Resumption,
        authentication := Authentication
    } = Secrets,
    #{epochs := Kept} = Limits,
    #{
        suite => Suite,
        context => Context,
        tree => Tree,
        me => Me,
        signature_key => SignatureKey,
        keys => Keys,
        secrets => #{
            init => Init,
            external => External,
            sender_data => SenderData,
            exporter => Exporter,
            membership => Membership,
            authentication => Authentication
        },
        ratchets => fuin_secret_tree:new(Suite, fuin_tree:leaves(Tree), Encryption),
        interim => fuin_transcript:interim(Suite, Confirmed, Tag),
        tag => Tag,
        pending => [],
        updates => #{},
        resumption => recent([{Epoch, Resumption} | Earlier], Kept),
        arrived => #{},
        staged => undefined,
        limits => Limits
    }.

-spec recent([{fuin_wire:u64(), binary()}], non_neg_integer()) -> [{fuin_wire:u64(), binary()}].
recent([Epoch | Earlier], Count) when Count > 0 -> [Epoch | recent(Earlier, Count - 1)];
recent(_, _) -> [].

%% The epoch each member came in, for those who came while this member was
%% there, once a commit has taken some out and put some in.
-spec arrived(
    t(), #{removed := [fuin_wire:u32()], added := [{fuin_wire:u32(), term()}], _ => _}, t()
) ->
    t().
arrived(#{arrived := Arrived}, #{removed := Removed, added := Added}, Next) ->
    #{context := #{epoch := Epoch}} = Next,
    Stayed = #{Leaf => Came || Leaf := Came <- Arrived, not lists:member(Leaf, Removed)},
    Next#{arrived := maps:merge(Stayed, #{Leaf => Epoch || {Leaf, _} <- Added})}.

%% The resumption secrets that every member holds who stays when a commit
%% takes some out: those of no epoch before the newest of them came in. One
%% who came before this member did was there for all that this member keeps.
-spec usable(t(), [fuin_wire:u32()]) -> [{fuin_wire:u64(), binary()}].
usable(#{resumption := Resumption, arrived := Arrived}, Removed) ->
    Gone = #{Leaf => [] || Leaf <- Removed},
    Newest = lists:max([0 | [Came || Leaf := Came <- Arrived, not is_map_key(Leaf, Gone)]]),
    [Kept || {Epoch, _} = Kept <- Resumption, Epoch >= Newest].

-doc """
Who comes in with a commit from outside the group, by the leaf node of its
path, and the leaf they would replace, if any: what a caller looks at to
choose the `external` of `handle/3`. Nothing is checked here. `handle/3`
checks the signature over all of it, with a key that same leaf node holds.
""".
-spec entering(fuin_wire:message()) ->
    {ok, fuin_wire:leaf_node(), Replaced :: fuin_wire:u32() | undefined}
    | {error, sender | path | proposals}.
entering(
    {public_message, #{
        content := #{sender := new_member_commit, content := {commit, Commit}}
    }}
) ->
    maybe
        #{proposals := Proposals, path := #{leaf_node := Leaf}} ?= Commit,
        {ok, _, Removes, _} ?= outside(Proposals),
        {ok, Leaf, replaced(Removes)}
    else
        #{} -> {error, path};
        {error, Reason} -> {error, Reason}
    end;
entering(_) ->
    {error, sender}.

-doc """
Takes a message of the group: a PublicMessage or a PrivateMessage.

A proposal is checked for who sent it and kept until a commit names it. One
from outside the group is taken from a sender the group lists, and from
someone who asks to be added only with `new_member`. A commit is checked in full and moves the group to the next epoch. A commit that
was made here and comes back from the delivery service as a PublicMessage
moves the group to what was staged; one sent as a PrivateMessage cannot be
opened by its sender, so use `merge/1`.

A commit by someone who comes in with it is taken only with `external`, and
only if it replaces the leaf that option names, or none. It is checked like
any other, and for what section 12.4.3.2 lets it hold: the way in, PSKs, and
one Remove at most. Whether its sender may be in the group, or in that
leaf's place, is not checked here.
""".
-spec handle(t(), fuin_wire:message(), handle_options()) ->
    {ok, event(), t()} | {error, reason()}.
handle(Group, Message, Opts) ->
    try
        true = known(Opts, [psks, now, external, new_member]),
        true = door(maps:get(external, Opts, false)),
        true = is_boolean(maps:get(new_member, Opts, false)),
        maybe
            {ok, Signed, Group1} ?= opened(Group, Message, Opts),
            taken(Group1, Signed, Opts)
        else
            {error, Reason} -> {error, Reason}
        end
    catch
        error:_ -> error(badarg)
    end.

opened(Group, {public_message, #{content := #{sender := {member, Leaf}}} = Message}, _) ->
    #{suite := Suite, context := Context, tree := Tree, secrets := #{membership := Key}} = Group,
    maybe
        {ok, #{signature_key := PublicKey}} ?= member(Tree, Leaf, sender),
        {ok, Signed} ?= fuin_framing:check_public(Suite, Key, PublicKey, Message, Context),
        {ok, Signed, Group}
    else
        {error, Reason} -> {error, Reason}
    end;
opened(
    Group,
    {public_message,
        #{content := #{sender := new_member_commit, content := {commit, Commit}}} = Message},
    Opts
) ->
    %% The key is the one the commit brings: the signature shows no more than
    %% that whoever sent the commit holds it.
    #{suite := Suite, context := Context} = Group,
    maybe
        ok ?= check(maps:get(external, Opts, false) =/= false, unsupported),
        #{path := #{leaf_node := #{signature_key := PublicKey}}} ?= Commit,
        ok ?= check(fuin_suite:encoded(Suite, PublicKey), signature_key),
        {ok, Signed} ?= fuin_framing:check_public(Suite, <<>>, PublicKey, Message, Context),
        {ok, Signed, Group}
    else
        #{} -> {error, path};
        {error, Reason} -> {error, Reason}
    end;
opened(Group, {public_message, #{content := #{sender := {external, Index}}} = Message}, _) ->
    %% Section 12.1.8: the group says who may propose from outside, in its
    %% context, and the key is the one it lists at that place.
    #{suite := Suite, context := #{extensions := Extensions} = Context} = Group,
    maybe
        {ok, Senders} ?= outsiders(Extensions),
        #{signature_key := PublicKey} ?= placed(Index, Senders),
        ok ?= check(fuin_suite:encoded(Suite, PublicKey), signature_key),
        {ok, Signed} ?= fuin_framing:check_public(Suite, <<>>, PublicKey, Message, Context),
        {ok, Signed, Group}
    else
        undefined -> {error, sender};
        {error, Reason} -> {error, Reason}
    end;
opened(
    Group,
    {public_message,
        #{content := #{sender := new_member_proposal, content := {proposal, {add, KeyPackage}}}} =
            Message},
    Opts
) ->
    %% The key is the one the key package brings, as for a commit from
    %% outside: the signature shows that whoever asks holds it, and no more.
    %% The key package is checked for what no commit could mend. Whether its
    %% credential fits the members is for the commit, which may remove one.
    #{suite := Suite, context := #{extensions := Extensions} = Context} = Group,
    #{leaf_node := #{signature_key := PublicKey}} = KeyPackage,
    maybe
        ok ?= check(maps:get(new_member, Opts, false), unsupported),
        ok ?= room(Group),
        ok ?= check(fuin_suite:encoded(Suite, PublicKey), signature_key),
        {ok, Signed} ?= fuin_framing:check_public(Suite, <<>>, PublicKey, Message, Context),
        {ok, Rules} ?= rules(Extensions, maps:get(now, Opts, undefined)),
        ok ?= fuin_key_package:check(Suite, KeyPackage, Rules),
        {ok, Signed, Group}
    else
        {error, Reason} -> {error, Reason}
    end;
opened(_, {public_message, _}, _) ->
    {error, sender};
opened(Group, {private_message, Message}, _) ->
    #{
        suite := Suite,
        context := #{group_id := GroupId, epoch := Epoch} = Context,
        tree := Tree,
        me := Me,
        secrets := #{sender_data := Secret},
        ratchets := Ratchets
    } = Group,
    maybe
        #{group_id := GroupId, epoch := Epoch} ?= Message,
        {ok, #{leaf := Leaf} = SenderData} ?= fuin_framing:open_sender(Suite, Secret, Message),
        ok ?= check(Leaf =/= Me, own),
        {ok, #{signature_key := PublicKey}} ?= member(Tree, Leaf, sender),
        {ok, Signed, Ratchets1} ?=
            fuin_framing:open_private(Suite, Ratchets, Message, SenderData, PublicKey, Context),
        {ok, Signed, Group#{ratchets := Ratchets1}}
    else
        #{} -> {error, epoch};
        {error, Reason} -> {error, Reason}
    end;
opened(_, _, _) ->
    {error, message}.

taken(
    Group, #{content := #{sender := new_member_commit, content := {commit, Commit}}} = Signed, Opts
) ->
    admitted(Group, Signed, Commit, Opts);
taken(
    Group,
    #{content := #{sender := {external, Index}, content := {proposal, Proposal}}} = Signed,
    _
) ->
    waiting(Group, {external, Index}, Proposal, Signed);
taken(
    Group,
    #{content := #{sender := new_member_proposal, content := {proposal, Proposal}}} = Signed,
    _
) ->
    waiting(Group, new_member, Proposal, Signed);
taken(Group, #{content := #{sender := {member, Sender}, content := Content}} = Signed, Opts) ->
    #{me := Me, staged := Staged} = Group,
    case Content of
        {application, Data} ->
            {ok, {application, Sender, Data}, Group};
        {proposal, Proposal} ->
            waiting(Group, Sender, Proposal, Signed);
        {commit, _} when Sender =:= Me ->
            #{auth := #{confirmation_tag := Tag}} = Signed,
            case Staged of
                #{tag := Mine} when is_binary(Tag) ->
                    case fuin_suite:equal(Tag, Mine) of
                        true -> {ok, {commit, Me}, Staged};
                        false -> {error, own}
                    end;
                _ ->
                    {error, own}
            end;
        {commit, Commit} ->
            advanced(Group, Sender, Signed, Commit, Opts)
    end.

-spec waiting(t(), proposer(), fuin_wire:proposal(), fuin_wire:authenticated_content()) ->
    {ok, event(), t()} | {error, reason()}.
waiting(Group, Sender, Proposal, Signed) ->
    case kept(Group, Sender, Proposal, Signed) of
        {ok, Ref, Group1} -> {ok, {proposal, Sender, Ref}, Group1};
        {error, Reason} -> {error, Reason}
    end.

%% A proposal waits under its reference, section 5.2, for a commit to name it.
kept(Group, Sender, Proposal, Signed) ->
    #{suite := Suite, pending := Pending} = Group,
    Ref = fuin_crypto:proposal_ref(Suite, fuin_encode:authenticated_content(Signed)),
    case {lists:keymember(Ref, 1, Pending), room(Group)} of
        {true, _} -> {ok, Ref, Group};
        {false, ok} -> {ok, Ref, Group#{pending := Pending ++ [{Ref, Sender, Proposal}]}};
        {false, {error, too_many}} -> {error, too_many}
    end.

room(#{pending := Pending, limits := #{proposals := Limit}}) ->
    check(length(Pending) < Limit, too_many).

%% Section 12.4.2.
advanced(Group, Sender, Signed, #{proposals := Proposals, path := Path}, Opts) ->
    #{me := Me, pending := Pending} = Group,
    maybe
        ok ?= bounded(Group, Proposals),
        {ok, List} ?= resolved(Pending, Sender, Proposals),
        {ok, #{removed := Removed, ids := Ids} = Change} ?=
            changed(Group, Sender, List, maps:get(now, Opts, undefined)),
        ok ?= check(Path =/= undefined orelse not path_required(List), path),
        ok ?= leafed(Group, Change, Sender, Path),
        false ?= lists:member(Me, Removed),
        {ok, Psks} ?= psks(Group, Removed, Ids, maps:get(psks, Opts, #{})),
        {ok, Next} ?= received(Group, Change, Sender, Path),
        #{secrets := #{init := Init}} = Group,
        {ok, Group1} ?= entered(Group, Init, Signed, Change, Next, Psks),
        {ok, {commit, Sender}, Group1}
    else
        true -> {ok, {removed, Sender}, Group};
        {error, Reason} -> {error, Reason}
    end.

%% Section 12.4.3.2: a commit by someone who comes in with it. The init
%% secret is the one its ExternalInit stands for, not the one of the epoch.
admitted(Group, Signed, #{proposals := Proposals, path := Path}, Opts) ->
    maybe
        ok ?= bounded(Group, Proposals),
        {ok, KemOutput, Removes, Ids} ?= outside(Proposals),
        ok ?= check(let_replace(maps:get(external, Opts, false), Removes), unsupported),
        {ok, Sender, Change} ?= brought(Group, Removes, Ids, Path),
        ok ?= leafed(Group, Change, Sender, Path),
        let_in(Group, Signed, KemOutput, Sender, Change, Path, Opts)
    else
        {error, Reason} -> {error, Reason}
    end.

let_in(Group, Signed, KemOutput, Sender, Change, Path, Opts) ->
    #{suite := Suite, me := Me, secrets := Secrets} = Group,
    #{removed := Removed, ids := Ids} = Change,
    maybe
        false ?= lists:member(Me, Removed),
        #{external := External} ?= Secrets,
        {ok, Psks} ?= psks(Group, Removed, Ids, maps:get(psks, Opts, #{})),
        {ok, Init} ?= fuin_key_schedule:init_from(Suite, External, KemOutput),
        {ok, Next} ?= received(Group, Change, Sender, Path),
        {ok, Group1} ?= entered(Group, Init, Signed, Change, Next, Psks),
        {ok, {entered, Sender, replaced(Removed)}, Group1}
    else
        true -> {ok, {removed, Sender}, Group};
        #{} -> {error, unsupported};
        {error, Reason} -> {error, Reason}
    end.

replaced([]) -> undefined;
replaced([Leaf]) -> Leaf.

door(false) -> true;
door(join) -> true;
door({replace, Leaf}) -> is_integer(Leaf) andalso Leaf >= 0;
door(_) -> false.

%% The caller said whether a leaf may be replaced, and which.
let_replace(join, []) -> true;
let_replace({replace, Leaf}, [Leaf]) -> true;
let_replace(_, _) -> false.

%% What a commit from outside may hold: one ExternalInit, one Remove at most
%% and PSKs, all of them in the commit itself. Someone outside cannot tell
%% whether a proposal that waits is valid.
-spec outside([fuin_wire:proposal_or_ref()]) ->
    {ok, binary(), [fuin_wire:u32()], [fuin_wire:psk_id()]} | {error, proposals}.
outside(Proposals) ->
    Removes = [Leaf || {proposal, {remove, Leaf}} <- Proposals],
    Ids = [Id || {proposal, {psk, Id}} <- Proposals],
    case [KemOutput || {proposal, {external_init, KemOutput}} <- Proposals] of
        [KemOutput] when
            length(Removes) =< 1, length(Proposals) =:= 1 + length(Removes) + length(Ids)
        ->
            case repeated(Ids) of
                false -> {ok, KemOutput, Removes, Ids};
                true -> {error, proposals}
            end;
        _ ->
            {error, proposals}
    end.

%% What `changed/4` gives for a commit of a member, for one from outside: the
%% tree with the leaf that is replaced taken out and room made for the one
%% that comes in. The update path sets that leaf and everything above it. A
%% leaf that replaces another has a key of its own, as an Update would have.
brought(Group, Removes, Ids, #{leaf_node := Leaf}) ->
    #{
        context := #{extensions := Extensions},
        tree := Tree,
        limits := #{leaves := MaxLeaves}
    } = Group,
    #{encryption_key := Key} = Leaf,
    Old = [Held || Index <- Removes, {ok, Held} <- [fuin_tree:key(Tree, 2 * Index)]],
    maybe
        {ok, Rules} ?= rules(Extensions, undefined),
        {ok, Sender, Tree1} ?= seated(Tree, Removes, Leaf, MaxLeaves),
        ok ?= check(not lists:member(Key, Old), duplicate_key),
        {ok, Sender, #{
            tree => Tree1,
            extensions => Extensions,
            rules => Rules,
            added => [{Sender, Leaf}],
            removed => Removes,
            ids => Ids
        }}
    else
        {error, Reason} -> {error, Reason}
    end.

%% A commit holds no more proposals than an epoch may, and names none twice:
%% the cost of a commit is then bounded by a limit the member chose.
bounded(#{limits := #{proposals := Limit}}, Proposals) ->
    Refs = [Ref || {reference, Ref} <- Proposals],
    maybe
        ok ?= check(length(Proposals) =< Limit, too_many),
        check(not repeated(Refs), proposals)
    end.

-spec resolved([pending()], fuin_wire:u32(), [fuin_wire:proposal_or_ref()]) ->
    {ok, [{proposer(), fuin_wire:proposal()}]} | {error, unknown_proposal}.
resolved(_, _, []) ->
    {ok, []};
resolved(Pending, Committer, [Item | Rest]) ->
    maybe
        {ok, One} ?= named(Pending, Committer, Item),
        {ok, More} ?= resolved(Pending, Committer, Rest),
        {ok, [One | More]}
    else
        {error, Reason} -> {error, Reason}
    end.

named(_, Committer, {proposal, Proposal}) ->
    {ok, {Committer, Proposal}};
named(Pending, _, {reference, Ref}) ->
    case lists:keyfind(Ref, 1, Pending) of
        {_, Sender, Proposal} -> {ok, {Sender, Proposal}};
        false -> {error, unknown_proposal}
    end.

path_required([]) ->
    true;
path_required(List) ->
    [] =/=
        [
            Kind
         || {_, {Kind, _}} <- List,
            Kind =:= update orelse Kind =:= remove orelse Kind =:= group_context_extensions
        ].

%% Sections 12.2 and 12.3: whether a list of proposals may be committed, and
%% the tree and the extensions it leaves. The PSKs it names are not looked up
%% here: a member the commit removes need not hold them.
changed(Group, Committer, List, Now) ->
    #{
        suite := Suite,
        context := #{group_id := GroupId, extensions := Current},
        tree := Tree,
        limits := #{leaves := MaxLeaves}
    } = Group,
    Updates = [{Sender, Leaf} || {Sender, {update, Leaf}} <- List, is_integer(Sender)],
    %% No Update from outside is kept, so this is empty. It is held all the
    %% same: one that got here would be left out of the commit without a word.
    Strays = [Sender || {Sender, {update, _}} <- List, not is_integer(Sender)],
    Removes = [Leaf || {_, {remove, Leaf}} <- List],
    Adds = [KeyPackage || {_, {add, KeyPackage}} <- List],
    Ids = [Id || {_, {psk, Id}} <- List],
    Replaced = [Extensions || {_, {group_context_extensions, Extensions}} <- List],
    Reinits = [Kind || {_, {reinit = Kind, _}} <- List],
    Inits = [Kind || {_, {external_init = Kind, _}} <- List],
    Targets = [Sender || {Sender, _} <- Updates] ++ Removes,
    maybe
        ok ?= check(Reinits =:= [], unsupported),
        ok ?=
            check(
                not lists:member(Committer, Targets) andalso not repeated(Targets) andalso
                    not repeated(Ids) andalso length(Replaced) =< 1 andalso Inits =:= [] andalso
                    Strays =:= [],
                proposals
            ),
        Extensions =
            case Replaced of
                [New | _] -> New;
                [] -> Current
            end,
        {ok, Rules} ?= rules(Extensions, Now),
        {ok, Tree1} ?= updated(Suite, GroupId, Rules, Tree, Updates),
        {ok, Tree2} ?= removed(Tree1, Removes),
        ok ?= check(length(fuin_tree:members(Tree2)) + length(Adds) =< MaxLeaves, too_large),
        {ok, Tree3, Added} ?= added(Suite, Rules, Tree2, Adds, 0),
        ok ?= check(fuin_tree:leaves(Tree3) =< MaxLeaves, too_large),
        ok ?= fuin_tree:distinct(Tree3),
        ok ?= fuin_leaf_node:typed(staying(Tree3, [])),
        ok ?= agreed(Suite, Rules, Tree3, Replaced),
        {ok, #{
            tree => Tree3,
            extensions => Extensions,
            rules => Rules,
            added => Added,
            removed => Removes,
            ids => Ids
        }}
    else
        {error, Reason} -> {error, Reason}
    end.

repeated(Items) -> length(lists:usort(Items)) =/= length(Items).

%% The extensions RFC 9420 defines for a group context are required
%% capabilities and external senders, section 17.3. This library claims no
%% other in its capabilities, so a group that has one is not a group it can be
%% in.
-spec rules([fuin_wire:extension()], fuin_wire:u64() | undefined) ->
    {ok, fuin_leaf_node:rules()} | {error, extensions}.
rules(Extensions, Now) ->
    Types = [Type || {Type, _} <- Extensions],
    case {Types -- [3, 5], [Data || {3, Data} <- Extensions], outsiders(Extensions)} of
        {[], [], {ok, _}} ->
            {ok, #{required => #{extensions => [], proposals => [], credentials => []}, now => Now}};
        {[], [Data], {ok, _}} ->
            case fuin_decode:required_capabilities(Data) of
                {ok, Required} -> {ok, #{required => Required, now => Now}};
                {error, malformed} -> {error, extensions}
            end;
        {_, _, _} ->
            {error, extensions}
    end.

%% Those who may propose from outside, section 12.1.8.1, in the order the
%% extension lists them.
-spec outsiders([fuin_wire:extension()]) ->
    {ok, [fuin_wire:external_sender()]} | {error, extensions}.
outsiders(Extensions) ->
    case [fuin_decode:external_senders(Data) || {5, Data} <- Extensions] of
        [] ->
            {ok, []};
        [{ok, Senders}] ->
            %% A credential that no leaf may hold is not listed either.
            Held = [
                none
             || #{credential := Credential} <- Senders,
                fuin_leaf_node:kind(Credential) =:= none
            ],
            case Held of
                [] -> {ok, Senders};
                _ -> {error, extensions}
            end;
        _ ->
            {error, extensions}
    end.

-spec placed(non_neg_integer(), [T]) -> T | undefined.
placed(_, []) -> undefined;
placed(0, [First | _]) -> First;
placed(Place, [_ | Rest]) -> placed(Place - 1, Rest).

updated(_, _, _, Tree, []) ->
    {ok, Tree};
updated(Suite, GroupId, Rules, Tree, [{Sender, Leaf} | Rest]) ->
    maybe
        {ok, #{encryption_key := Old}} ?= fuin_tree:member(Tree, Sender),
        ok ?= fuin_leaf_node:suits(Suite, Leaf, update, Rules),
        ok ?= check(maps:get(encryption_key, Leaf) =/= Old, proposals),
        ok ?= check(fuin_leaf_node:verify(Suite, Leaf, {GroupId, Sender}), signature),
        updated(Suite, GroupId, Rules, fuin_tree:update(Tree, Sender, Leaf), Rest)
    else
        {error, no_member} -> {error, proposals};
        {error, Reason} -> {error, Reason}
    end.

removed(Tree, []) ->
    {ok, Tree};
removed(Tree, [Leaf | Rest]) ->
    case fuin_tree:member(Tree, Leaf) of
        {ok, _} -> removed(fuin_tree:remove(Tree, Leaf), Rest);
        {error, no_member} -> {error, proposals}
    end.

-spec added(
    fuin_suite:t(),
    fuin_leaf_node:rules(),
    fuin_tree:t(),
    [fuin_wire:key_package()],
    fuin_wire:u32()
) ->
    {ok, fuin_tree:t(), [{fuin_wire:u32(), fuin_wire:key_package()}]} | {error, reason()}.
added(_, _, Tree, [], _) ->
    {ok, Tree, []};
added(Suite, Rules, Tree, [#{leaf_node := Leaf} = KeyPackage | Rest], From) ->
    maybe
        ok ?= fuin_key_package:check(Suite, KeyPackage, Rules),
        {Index, Tree1} = fuin_tree:add(Tree, Leaf, From),
        {ok, Tree2, Added} ?= added(Suite, Rules, Tree1, Rest, Index + 1),
        {ok, Tree2, [{Index, KeyPackage} | Added]}
    else
        {error, Reason} -> {error, Reason}
    end.

%% New extensions bind every member, not only the ones a commit brings in.
agreed(_, _, _, []) -> ok;
agreed(Suite, Rules, Tree, [_]) -> suited(Suite, Rules, fuin_tree:members(Tree)).

%% The PSKs a commit or a Welcome names, each with its key, section 8.4. A
%% resumption PSK is the resumption secret of an epoch this member was in.
-spec looked_up(
    fuin_suite:t(),
    none | {binary(), [{fuin_wire:u64(), binary()}]},
    [fuin_wire:psk_id()],
    #{binary() => binary()}
) -> {ok, [{fuin_wire:psk_id(), binary()}]} | {error, psk}.
looked_up(_, _, [], _) ->
    {ok, []};
looked_up(Suite, Known, [Id | Rest], External) ->
    maybe
        {ok, Psk} ?= psk(Suite, Known, Id, External),
        {ok, More} ?= looked_up(Suite, Known, Rest, External),
        {ok, [{Id, Psk} | More]}
    else
        {error, Reason} -> {error, Reason}
    end.

psk(Suite, Known, Id, External) ->
    Size = fuin_suite:nh(Suite),
    case {Id, Known} of
        {{external, Name, Nonce}, _} when byte_size(Nonce) =:= Size ->
            held(maps:find(Name, External));
        {{resumption, application, GroupId, Epoch, Nonce}, {GroupId, Epochs}} when
            byte_size(Nonce) =:= Size
        ->
            held(lists:keyfind(Epoch, 1, Epochs));
        {_, _} ->
            {error, psk}
    end.

held({_, Psk}) when is_binary(Psk) -> {ok, Psk};
held(_) -> {error, psk}.

psks(Group, Removed, Ids, External) ->
    #{suite := Suite, context := #{group_id := GroupId}} = Group,
    looked_up(Suite, {GroupId, usable(Group, Removed)}, Ids, External).

%% The tree, the keys and the commit secret a commit leaves a member who
%% receives it, before the transcript and the key schedule move on.
received(Group, Change, _, undefined) ->
    {ok, pathless(Group, Change)};
received(Group, Change, Sender, Path) ->
    #{suite := Suite, context := Context, me := Me} = Group,
    #{tree := Tree, extensions := Extensions, added := Added} = Change,
    fuin_treekem:decap(
        Suite,
        Tree,
        pruned(Group, Tree),
        Me,
        Sender,
        Path,
        provisional(Context, Extensions, <<>>),
        [Index || {Index, _} <- Added]
    ).

%% The leaf a commit gives its sender is one a commit may carry, the sender
%% signed it, and its signature key is no other member's, section 7.3. A
%% member the commit removes can check this much of the path and no more.
leafed(_, _, _, undefined) ->
    ok;
leafed(Group, #{rules := Rules, tree := Tree}, Sender, #{leaf_node := Leaf}) ->
    #{suite := Suite, context := #{group_id := GroupId}} = Group,
    #{signature_key := Key} = Leaf,
    Taken = [
        Index
     || {Index, #{signature_key := Held}} <- fuin_tree:members(Tree), Held =:= Key, Index =/= Sender
    ],
    maybe
        ok ?= fuin_leaf_node:suits(Suite, Leaf, commit, Rules),
        ok ?= check(Taken =:= [], duplicate_key),
        ok ?= fuin_leaf_node:typed([Leaf | staying(Tree, [Sender])]),
        check(fuin_leaf_node:verify(Suite, Leaf, {GroupId, Sender}), signature)
    end.

pathless(Group, #{tree := Tree, extensions := Extensions}) ->
    #{suite := Suite, context := Context} = Group,
    #{
        tree => Tree,
        keys => pruned(Group, Tree),
        commit_secret => binary:copy(<<0>>, fuin_suite:nh(Suite)),
        context => provisional(Context, Extensions, fuin_tree:hash(Suite, Tree))
    }.

provisional(#{epoch := Epoch} = Context, Extensions, TreeHash) ->
    Context#{epoch := Epoch + 1, tree_hash := TreeHash, extensions := Extensions}.

%% The private keys that are still of use once proposals have changed the
%% tree: those of nodes the proposals left alone, and the key of this member's
%% own update if it was among them.
-spec pruned(t(), fuin_tree:t()) -> fuin_treekem:keys().
pruned(#{tree := Old, keys := Keys, me := Me, updates := Updates}, New) ->
    Kept = #{Index => Key || Index := Key <- Keys, unchanged(Old, New, Index)},
    case fuin_tree:key(New, 2 * Me) of
        {ok, Public} when is_map_key(Public, Updates) -> Kept#{2 * Me => maps:get(Public, Updates)};
        _ -> Kept
    end.

unchanged(Old, New, Index) ->
    case fuin_tree:key(New, Index) of
        {ok, Key} -> fuin_tree:key(Old, Index) =:= {ok, Key};
        {error, blank} -> false
    end.

%% The context and the secrets of the epoch a commit begins.
schedule(Suite, Interim, Init, Signed, Next, Psks) ->
    #{context := Provisional, commit_secret := CommitSecret} = Next,
    Confirmed = fuin_transcript:confirmed(Suite, Interim, Signed),
    Context = Provisional#{confirmed_transcript_hash := Confirmed},
    Encoded = fuin_encode:group_context(Context),
    PskSecret = fuin_key_schedule:psk_secret(Suite, Psks),
    Joiner = fuin_key_schedule:joiner(Suite, Init, CommitSecret, Encoded),
    {Context, Joiner, PskSecret, fuin_key_schedule:epoch(Suite, Joiner, PskSecret, Encoded)}.

entered(Group, Init, Signed, Change, #{tree := Tree, keys := Keys} = Next, Psks) ->
    #{
        suite := Suite,
        interim := Interim,
        me := Me,
        signature_key := SignatureKey,
        resumption := Resumption,
        limits := Limits
    } = Group,
    #{auth := #{confirmation_tag := Tag}} = Signed,
    {Context, _, _, Secrets} = schedule(Suite, Interim, Init, Signed, Next, Psks),
    #{confirmed_transcript_hash := Confirmed} = Context,
    #{confirmation := Key} = Secrets,
    case
        is_binary(Tag) andalso
            fuin_key_schedule:check_confirmation_tag(Suite, Key, Confirmed, Tag)
    of
        true ->
            {ok,
                arrived(
                    Group,
                    Change,
                    started(
                        Suite,
                        Context,
                        Tree,
                        Me,
                        SignatureKey,
                        Keys,
                        Secrets,
                        Tag,
                        Resumption,
                        Limits
                    )
                )};
        false ->
            {error, confirmation_tag}
    end.

-doc """
Makes a proposal and the message that carries it. The proposal is kept here
as well, so a commit made here can name it.
""".
-spec propose(t(), proposal(), propose_options()) ->
    {ok, fuin_wire:message(), t()} | {error, reason()}.
propose(Group, Spec, Opts) ->
    try
        true = known(Opts, [now, wire, padding, aad]),
        #{me := Me} = Group,
        maybe
            ok ?= room(Group),
            {Proposal, Group1} = made(Group, Spec),
            ok ?= sendable(Group, Proposal, maps:get(now, Opts, undefined), []),
            {Signed, Message, Group2} = sent(Group1, {proposal, Proposal}, Opts),
            {ok, _, Group3} ?= kept(Group2, Me, Proposal, Signed),
            {ok, Message, Group3}
        else
            {error, Reason} -> {error, Reason}
        end
    catch
        error:_ -> error(badarg)
    end.

%% What this member will not send, section 12.1: a proposal that reads back
%% as something else, a key package that does not check, a Remove of nobody,
%% extensions the group cannot have and a resumption PSK that a member does
%% not hold who is not among the removed. Whether a proposal goes with the
%% others that wait is for the commit to say.
-spec sendable(t(), fuin_wire:proposal(), fuin_wire:u64() | undefined, [fuin_wire:u32()]) ->
    ok | {error, reason()}.
sendable(Group, Proposal, Now, Removed) ->
    #{suite := Suite, context := #{extensions := Extensions}, tree := Tree} = Group,
    maybe
        ok ?=
            check(
                fuin_decode:proposal(fuin_encode:proposal(Proposal)) =:= {ok, Proposal}, malformed
            ),
        case Proposal of
            {add, #{leaf_node := Leaf} = KeyPackage} ->
                maybe
                    {ok, Rules} ?= rules(Extensions, Now),
                    ok ?= fuin_key_package:check(Suite, KeyPackage, Rules),
                    fuin_leaf_node:typed([Leaf | staying(Tree, Removed)])
                else
                    {error, Reason} -> {error, Reason}
                end;
            {remove, Leaf} ->
                check(fuin_tree:member(Tree, Leaf) =/= {error, no_member}, proposals);
            {group_context_extensions, New} ->
                case rules(New, Now) of
                    {ok, _} -> ok;
                    {error, extensions} -> {error, extensions}
                end;
            {psk, {resumption, _, _, _, _} = Id} ->
                case psks(Group, Removed, [Id], #{}) of
                    {ok, _} -> ok;
                    {error, psk} -> {error, psk}
                end;
            _ ->
                ok
        end
    end.

-spec made(t(), proposal()) -> {fuin_wire:proposal(), t()}.
made(Group, {add, KeyPackage}) ->
    {{add, KeyPackage}, Group};
made(Group, {remove, Leaf}) ->
    {{remove, Leaf}, Group};
made(#{suite := Suite} = Group, {psk, Id}) when is_binary(Id) ->
    {{psk, {external, Id, crypto:strong_rand_bytes(fuin_suite:nh(Suite))}}, Group};
made(#{suite := Suite, context := #{group_id := GroupId}} = Group, {resumption, Epoch}) ->
    Nonce = crypto:strong_rand_bytes(fuin_suite:nh(Suite)),
    {{psk, {resumption, application, GroupId, Epoch, Nonce}}, Group};
made(Group, {extensions, Extensions}) ->
    {{group_context_extensions, Extensions}, Group};
made(Group, update) ->
    #{
        suite := Suite,
        context := #{group_id := GroupId},
        tree := Tree,
        me := Me,
        signature_key := SignatureKey,
        updates := Updates
    } = Group,
    {ok, Current} = fuin_tree:member(Tree, Me),
    {Public, Private} = fuin_hpke:derive_key_pair(
        Suite, crypto:strong_rand_bytes(fuin_suite:nh(Suite))
    ),
    Leaf = fuin_leaf_node:sign(
        Suite, SignatureKey, Current#{encryption_key := Public, source := update}, {GroupId, Me}
    ),
    {{update, Leaf}, Group#{updates := Updates#{Public => Private}}}.

-spec sent(t(), fuin_wire:content(), commit_options() | propose_options() | seal_options()) ->
    {fuin_wire:authenticated_content(), fuin_wire:message(), t()}.
sent(Group, Content, Opts) ->
    Signed = signed(Group, Content, Opts),
    {Message, Group1} = wrapped(Group, Signed, Opts),
    {Signed, Message, Group1}.

signed(Group, {Type, _} = Content, Opts) ->
    #{
        suite := Suite,
        context := #{group_id := GroupId, epoch := Epoch} = Context,
        me := Me,
        signature_key := SignatureKey
    } = Group,
    Wire =
        case Type of
            application -> private_message;
            _ -> maps:get(wire, Opts, private_message)
        end,
    fuin_framing:sign(
        Suite,
        SignatureKey,
        Wire,
        #{
            group_id => GroupId,
            epoch => Epoch,
            sender => {member, Me},
            authenticated_data => maps:get(aad, Opts, <<>>),
            content => Content
        },
        Context
    ).

-spec wrapped(
    t(), fuin_wire:authenticated_content(), commit_options() | propose_options() | seal_options()
) -> {fuin_wire:message(), t()}.
wrapped(Group, #{wire_format := public_message} = Signed, _) ->
    #{suite := Suite, context := Context, secrets := #{membership := Key}} = Group,
    {{public_message, fuin_framing:public(Suite, Key, Signed, Context)}, Group};
wrapped(Group, #{wire_format := private_message} = Signed, Opts) ->
    #{suite := Suite, secrets := #{sender_data := Secret}, ratchets := Ratchets} = Group,
    {Message, Ratchets1} = fuin_framing:private(
        Suite, Ratchets, Secret, Signed, maps:get(padding, Opts, 0)
    ),
    {{private_message, Message}, Group#{ratchets := Ratchets1}}.

-doc """
Commits the proposals that wait and the ones given in `proposals`, section
12.4.1.

What waits from outside the group is committed like a member's unless
`leave` names it. An Add from someone who asked to be added goes into the
commit itself, as an Add of this member's, after the proposals that go by
reference: a member that did not take the request can follow the commit.
Where two would add one key package, or the tree has room for fewer, the
request is the one left out.

A proposal that waits and cannot be committed is left out, and its reference
comes back in `dropped`: one that is not valid, one for a leaf or a key that
another has, where a Remove goes before an Update and a later Update before
an earlier, a Remove of this member, and an Update this member proposed
itself, since the commit gives it a new leaf anyway. One given in `proposals`
that cannot be committed is an error, and so is a commit that with them
would hold more than `max_proposals`.

`commit` is for the group and `welcome`, if anyone was added, for the new
members. The group that comes back is still in its epoch, with the next one
staged: see `merge/1`. Keep it even if the delivery service refuses the
commit, and call `discard/1` on it before committing again.
""".
-spec commit(t(), commit_options()) ->
    {ok,
        #{
            commit := fuin_wire:message(),
            welcome := fuin_wire:message() | undefined,
            dropped := [Ref :: binary()]
        },
        t()}
    | {error, reason()}.
commit(Group, Opts) ->
    try
        true = known(Opts, [proposals, leave, path, ratchet_tree, psks, now, wire, padding, aad]),
        #{me := Me, pending := Pending, staged := Staged, limits := #{proposals := Limit}} = Group,
        Left = maps:get(leave, Opts, []),
        [] = [Ref || Ref <- Left, not is_binary(Ref)],
        Waiting = carried(Me, [Each || {Ref, _, _} = Each <- Pending, not lists:member(Ref, Left)]),
        Inline = [{Me, inline(Group, Spec)} || Spec <- maps:get(proposals, Opts, [])],
        maybe
            ok ?= check(Staged =:= undefined, staged),
            ok ?=
                sent_along(
                    Group,
                    [Proposal || {_, Proposal} <- Inline],
                    [Leaf || {_, {remove, Leaf}} <- Inline]
                ),
            {ok, _, _} ?= settled(Group, Inline, Opts),
            {Kept, Change, Psks} = chosen(Group, Waiting, Inline, Opts),
            List = listed(Kept) ++ Inline,
            ok ?= check(length(List) =< Limit, too_many),
            Asked = [Ref || {Ref, new_member, _} <- Pending],
            Proposals = [item(Asked, Each) || Each <- Kept] ++ [{proposal, P} || {_, P} <- Inline],
            Pathed = maps:get(path, Opts, true) orelse path_required(List),
            Taken = [Ref || {Ref, _, _} <- Kept],
            Dropped = [Ref || {Ref, _, _} <- Pending, not lists:member(Ref, Taken)],
            committed(Group, Change, Psks, Proposals, Pathed, Dropped, Opts)
        else
            {error, Reason} -> {error, Reason}
        end
    catch
        error:_ -> error(badarg)
    end.

%% What someone outside asked for is checked as those who get the commit
%% take it: an Add by value is the committer's, and these go last.
-spec carried(fuin_wire:u32(), [pending()]) -> [pending()].
carried(Me, Waiting) ->
    [Each || {_, Sender, _} = Each <- Waiting, Sender =/= new_member] ++
        [{Ref, Me, Proposal} || {Ref, new_member, Proposal} <- Waiting].

%% In the order that was checked: what was asked for by value, the rest by
%% reference.
item(Asked, {Ref, _, Proposal}) ->
    case lists:member(Ref, Asked) of
        true -> {proposal, Proposal};
        false -> {reference, Ref}
    end.

inline(Group, Spec) when Spec =/= update ->
    {Proposal, _} = made(Group, Spec),
    Proposal.

sent_along(_, [], _) ->
    ok;
sent_along(Group, [Proposal | Rest], Removed) ->
    case sendable(Group, Proposal, undefined, Removed) of
        ok -> sent_along(Group, Rest, Removed);
        {error, Reason} -> {error, Reason}
    end.

listed(Pending) ->
    [{Sender, Proposal} || {_, Sender, Proposal} <- Pending].

%% Whether this member may commit a list of proposals, with what it leaves and
%% the PSKs it names. A new member holds no resumption PSK, so a commit made
%% here names none when it adds one.
settled(#{me := Me} = Group, List, Opts) ->
    maybe
        {ok, #{ids := Ids, added := Added, removed := Removed} = Change} ?=
            changed(Group, Me, List, maps:get(now, Opts, undefined)),
        ok ?= check(Added =:= [] orelse [] =:= [Id || Id <- Ids, resumed(Id)], psk),
        {ok, Psks} ?= psks(Group, Removed, Ids, maps:get(psks, Opts, #{})),
        {ok, Change, Psks}
    else
        {error, Reason} -> {error, Reason}
    end.

%% The proposals that wait and can be committed along with the ones the caller
%% gave, section 12.2. All of them, most of the time. If not, the ones that
%% `sound/4` keeps, then those without new extensions, then the Removes among
%% them, and failing that none.
chosen(Group, Pending, Inline, Opts) ->
    case settled(Group, listed(Pending) ++ Inline, Opts) of
        {ok, Change, Psks} ->
            {Pending, Change, Psks};
        {error, _} ->
            Sound = sound(Group, Pending, Inline, Opts),
            Plain = [Each || {_, _, {Kind, _}} = Each <- Sound, Kind =/= group_context_extensions],
            Removes = [Each || {_, _, {remove, _}} = Each <- Sound],
            narrowed(Group, [Sound, Plain, Removes, []], Pending, Inline, Opts)
    end.

narrowed(Group, [Taken | Fewer], Pending, Inline, Opts) ->
    Kept = [Each || Each <- Pending, lists:member(Each, Taken)],
    case settled(Group, listed(Kept) ++ Inline, Opts) of
        {ok, Change, Psks} -> {Kept, Change, Psks};
        {error, _} -> narrowed(Group, Fewer, Pending, Inline, Opts)
    end.

-type facts() :: #{
    suite := fuin_suite:t(),
    group_id := binary(),
    me := fuin_wire:u32(),
    tree := fuin_tree:t(),
    rules := fuin_leaf_node:rules(),
    signatures := #{binary() => fuin_wire:u32()},
    held := #{binary() => []},
    resumption := [{fuin_wire:u64(), binary()}],
    external := #{binary() => binary()},
    census := fuin_leaf_node:census()
}.

%% Picks among the proposals that wait, so that what is left goes together.
%% The Removes first, since a Remove wins a leaf from an Update. Then one set
%% of extensions, the latest Update of each member, the Adds there is room
%% for and the PSKs this member holds. A proposal is passed over if it is not
%% valid or if an earlier one has a claim on the same leaf or key.
%%
%% The tree is walked a fixed number of times and each proposal is then held
%% against what was found, so the work does not grow with the tree times the
%% proposals: any member can fill the list with proposals that cannot be
%% committed.
-spec sound(t(), [pending()], [{fuin_wire:u32(), fuin_wire:proposal()}], commit_options()) ->
    [pending()].
sound(Group, Pending, Inline, Opts) ->
    #{
        suite := Suite,
        context := #{group_id := GroupId, extensions := Current},
        tree := Tree,
        me := Me,
        limits := #{leaves := MaxLeaves}
    } = Group,
    Now = maps:get(now, Opts, undefined),
    {ok, Rules0} = rules(Current, Now),
    Facts0 = #{
        suite => Suite,
        group_id => GroupId,
        me => Me,
        tree => Tree,
        rules => Rules0,
        signatures => #{},
        held => #{},
        resumption => [],
        external => maps:get(psks, Opts, #{}),
        census => fuin_leaf_node:census([])
    },
    Seen0 = #{Claim => [] || {Sender, Proposal} <- Inline, Claim <- claims(Sender, Proposal)},
    {Removes, Seen1, _} = picked(Facts0, [Each || {_, _, {remove, _}} = Each <- Pending], Seen0),
    Removed =
        [Leaf || {_, {remove, Leaf}} <- Inline] ++ [Leaf || {_, _, {remove, Leaf}} <- Removes],
    {ok, Tree1} = removed(Tree, Removed),
    Members = fuin_tree:members(Tree1),
    {Extended, Rules} = extended(Suite, Rules0, Members, Now, Pending, Inline, Seen1),
    Facts = Facts0#{
        tree := Tree1,
        rules := Rules,
        resumption := usable(Group, Removed),
        signatures := #{Key => Leaf || {Leaf, #{signature_key := Key}} <- Members},
        held := #{Key => [] || Key <- fuin_tree:keys(Tree1)},
        census := fuin_leaf_node:census(
            staying(Tree1, []) ++ [Leaf || {_, {add, #{leaf_node := Leaf}}} <- Inline]
        )
    },
    Updates = newest([Each || {_, _, {update, _}} = Each <- Pending], []),
    {Updated, Seen2, Facts1} = picked(Facts, Updates, Seen1),
    {Adds, Seen3, _} = picked(Facts1, [Each || {_, _, {add, _}} = Each <- Pending], Seen2),
    Given = length([Add || {_, {add, _}} = Add <- Inline]),
    Room = widest(fuin_tree:leaves(Tree1), MaxLeaves) - length(Members) - Given,
    Entering =
        case [Id || {_, {psk, Id}} <- Inline, resumed(Id)] of
            [] -> first(Adds, Room);
            [_ | _] -> []
        end,
    Grown = Given > 0 orelse Entering =/= [],
    {Psks, _, _} = picked(
        Facts,
        [Each || {_, _, {psk, Id}} = Each <- Pending, not (Grown andalso resumed(Id))],
        Seen3
    ),
    Removes ++ Extended ++ Updated ++ Entering ++ Psks.

resumed({resumption, _, _, _, _}) -> true;
resumed({external, _, _}) -> false.

%% New extensions: those the caller gave, or else the first that wait and
%% that every member who stays can live with.
extended(Suite, Rules0, Members, Now, Pending, Inline, Seen) ->
    Given = [Extensions || {_, {group_context_extensions, Extensions}} <- Inline],
    Waiting = [
        {Each, Rules}
     || {_, _, {group_context_extensions, Extensions}} = Each <- Pending,
        {ok, Rules} <- [rules(Extensions, Now)]
    ],
    case {Given, Waiting, is_map_key(extensions, Seen)} of
        {[Extensions], _, _} ->
            {ok, Rules} = rules(Extensions, Now),
            {[], Rules};
        {[], [{Each, Rules} | _], false} ->
            case suited(Suite, Rules, Members) of
                ok -> {[Each], Rules};
                {error, _} -> {[], Rules0}
            end;
        {[], _, _} ->
            {[], Rules0}
    end.

-spec picked(facts(), [pending()], #{term() => []}) ->
    {[pending()], #{term() => []}, facts()}.
picked(Facts, [], Seen) ->
    {[], Seen, Facts};
picked(Facts, [{_, Sender, Proposal} = Each | Rest], Seen) ->
    Claims = claims(Sender, Proposal),
    Free = [] =:= [Claim || Claim <- Claims, is_map_key(Claim, Seen)],
    case Free andalso fits(Facts, Each) of
        true ->
            case counted(Facts, Each) of
                {ok, Facts1} ->
                    {More, Seen1, Facts2} = picked(
                        Facts1, Rest, maps:merge(Seen, #{Claim => [] || Claim <- Claims})
                    ),
                    {[Each | More], Seen1, Facts2};
                error ->
                    picked(Facts, Rest, Seen)
            end;
        false ->
            picked(Facts, Rest, Seen)
    end.

%% Section 7.3 for a leaf that a proposal brings: every member still lists
%% the credential type of every member once it is in, those that proposals
%% picked before it brought among them.
-spec counted(facts(), pending()) -> {ok, facts()} | error.
counted(#{tree := Tree, census := Census} = Facts, {_, Sender, {update, Leaf}}) when
    is_integer(Sender)
->
    case fuin_tree:member(Tree, Sender) of
        {ok, Old} ->
            recounted(
                Facts, fuin_leaf_node:added(fuin_leaf_node:removed(Census, Old), Leaf)
            );
        {error, no_member} ->
            error
    end;
counted(#{census := Census} = Facts, {_, _, {add, #{leaf_node := Leaf}}}) ->
    recounted(Facts, fuin_leaf_node:added(Census, Leaf));
counted(Facts, _) ->
    {ok, Facts}.

recounted(Facts, {ok, Census}) -> {ok, Facts#{census := Census}};
recounted(_, {error, credential}) -> error.

%% What a proposal takes that no other proposal in the same commit may take.
claims(_, {remove, Leaf}) ->
    [{leaf, Leaf}];
claims(Sender, {update, #{signature_key := Signature, encryption_key := Encryption}}) ->
    [{leaf, Sender}, {signature, Signature}, {encryption, Encryption}];
claims(_, {add, #{leaf_node := #{signature_key := Signature, encryption_key := Encryption}}}) ->
    [{signature, Signature}, {encryption, Encryption}];
claims(_, {group_context_extensions, _}) ->
    [extensions];
claims(_, {psk, Id}) ->
    [{psk, Id}];
claims(_, _) ->
    [].

%% Whether a proposal is valid in the tree the Removes leave.
-spec fits(facts(), pending()) -> boolean().
fits(#{tree := Tree, me := Me}, {_, _, {remove, Leaf}}) ->
    Leaf =/= Me andalso fuin_tree:member(Tree, Leaf) =/= {error, no_member};
fits(#{me := Me} = Facts, {_, Sender, {update, Leaf}}) when is_integer(Sender), Sender =/= Me ->
    #{suite := Suite, group_id := GroupId, tree := Tree, rules := Rules} = Facts,
    #{signature_key := Signature, encryption_key := Encryption} = Leaf,
    fuin_tree:member(Tree, Sender) =/= {error, no_member} andalso
        free(Facts, Signature, Encryption, Sender) andalso
        fuin_leaf_node:suits(Suite, Leaf, update, Rules) =:= ok andalso
        fuin_leaf_node:verify(Suite, Leaf, {GroupId, Sender});
fits(Facts, {_, _, {add, #{leaf_node := Leaf} = KeyPackage}}) ->
    #{suite := Suite, rules := Rules} = Facts,
    #{signature_key := Signature, encryption_key := Encryption} = Leaf,
    free(Facts, Signature, Encryption, none) andalso
        fuin_key_package:check(Suite, KeyPackage, Rules) =:= ok;
fits(Facts, {_, _, {psk, Id}}) ->
    #{suite := Suite, group_id := GroupId, resumption := Resumption, external := External} = Facts,
    psk(Suite, {GroupId, Resumption}, Id, External) =/= {error, psk};
fits(_, _) ->
    false.

%% No node has the encryption key, and no member but the owner the signature
%% key.
free(#{signatures := Signatures, held := Held}, Signature, Encryption, Owner) ->
    not is_map_key(Encryption, Held) andalso
        case Signatures of
            #{Signature := Leaf} -> Leaf =:= Owner;
            #{} -> true
        end.

%% `lists:reverse/1`, with a type the checker keeps.
-spec newest([pending()], [pending()]) -> [pending()].
newest([], Later) -> Later;
newest([Each | Rest], Later) -> newest(Rest, [Each | Later]).

%% The most leaves the tree can come to have without passing the limit.
widest(Leaves, Limit) when 2 * Leaves =< Limit -> widest(2 * Leaves, Limit);
widest(Leaves, _) -> Leaves.

first([Each | Rest], Count) when Count > 0 -> [Each | first(Rest, Count - 1)];
first(_, _) -> [].

committed(Group, Change, Psks, Proposals, Pathed, Dropped, Opts) ->
    #{
        suite := Suite,
        interim := Interim,
        me := Me,
        signature_key := SignatureKey,
        secrets := #{init := Init},
        resumption := Resumption,
        limits := Limits
    } = Group,
    #{added := Added} = Change,
    Next = #{tree := Tree, keys := Keys} = made_path(Group, Change, Pathed),
    Unconfirmed =
        #{auth := Auth} = signed(
            Group, {commit, #{proposals => Proposals, path => maps:get(path, Next)}}, Opts
        ),
    {Context, Joiner, PskSecret, Secrets} = schedule(
        Suite, Interim, Init, Unconfirmed, Next, Psks
    ),
    #{confirmed_transcript_hash := Confirmed} = Context,
    #{confirmation := Key} = Secrets,
    Tag = fuin_key_schedule:confirmation_tag(Suite, Key, Confirmed),
    {Message, Group1} = wrapped(Group, Unconfirmed#{auth := Auth#{confirmation_tag := Tag}}, Opts),
    Staged = arrived(
        Group,
        Change,
        started(Suite, Context, Tree, Me, SignatureKey, Keys, Secrets, Tag, Resumption, Limits)
    ),
    Welcome = welcome(Staged, Joiner, PskSecret, Psks, Added, maps:get(path_secrets, Next), Opts),
    {ok, #{commit => Message, welcome => Welcome, dropped => Dropped}, Group1#{staged := Staged}}.

%% What `received/4` gives a member who receives the commit, for the one who
%% makes it, with the update path and its path secrets if there is one.
made_path(Group, #{tree := Tree, extensions := Extensions, added := Added}, true) ->
    #{suite := Suite, context := Context, me := Me, signature_key := SignatureKey} = Group,
    {ok, Template} = fuin_tree:member(Tree, Me),
    fuin_treekem:encap(
        Suite,
        Tree,
        pruned(Group, Tree),
        Me,
        Template,
        SignatureKey,
        provisional(Context, Extensions, <<>>),
        [Index || {Index, _} <- Added]
    );
made_path(Group, Change, false) ->
    (pathless(Group, Change))#{path => undefined, path_secrets => []}.

welcome(_, _, _, _, [], _, _) ->
    undefined;
welcome(Staged, Joiner, PskSecret, Psks, Added, PathSecrets, Opts) ->
    #{suite := Suite, tree := Tree} = Staged,
    GroupInfo = signed_info(Staged, [], Opts),
    Leaves = fuin_tree:leaves(Tree),
    Members = [
        {KeyPackage, lowest(fuin_tree_math:direct_path(2 * Index, Leaves), PathSecrets)}
     || {Index, KeyPackage} <- Added
    ],
    {welcome,
        fuin_welcome:seal(Suite, GroupInfo, Joiner, PskSecret, [Id || {Id, _} <- Psks], Members)}.

%% The path secret of the lowest parent a new member shares with the
%% committer. The path secrets come lowest first.
-spec lowest([fuin_tree_math:index()], [{fuin_tree_math:index(), binary()}]) ->
    binary() | undefined.
lowest(_, []) ->
    undefined;
lowest(Path, [{Parent, Secret} | Above]) ->
    case lists:member(Parent, Path) of
        true -> Secret;
        false -> lowest(Path, Above)
    end.

-doc """
Drops the commit that is staged, for when the delivery service has refused
it. The group stays in its epoch and can commit again. If the group did take
the commit, this member is out of step with it for good.
""".
-spec discard(t()) -> t().
discard(Group) ->
    try
        #{staged := _} = Group,
        Group#{staged := undefined}
    catch
        error:_ -> error(badarg)
    end.

-doc "Moves to the epoch a commit made here has staged.".
-spec merge(t()) -> {ok, t()} | {error, nothing}.
merge(Group) ->
    try
        case Group of
            #{staged := undefined} -> {error, nothing};
            #{staged := Staged} -> {ok, Staged}
        end
    catch
        error:_ -> error(badarg)
    end.

-doc "An application message, as a PrivateMessage.".
-spec seal(t(), binary(), seal_options()) -> {ok, fuin_wire:message(), t()}.
seal(Group, Data, Opts) ->
    try
        true = known(Opts, [padding, aad]),
        true = is_binary(Data),
        {_, Message, Group1} = sent(Group, {application, Data}, Opts),
        {ok, Message, Group1}
    catch
        error:_ -> error(badarg)
    end.

-doc "The id of the group.".
-spec id(t()) -> binary().
id(Group) ->
    try
        #{context := #{group_id := GroupId}} = Group,
        GroupId
    catch
        error:_ -> error(badarg)
    end.

-doc "The epoch the group is in.".
-spec epoch(t()) -> fuin_wire:u64().
epoch(Group) ->
    try
        #{context := #{epoch := Epoch}} = Group,
        Epoch
    catch
        error:_ -> error(badarg)
    end.

-doc "This member's leaf index.".
-spec me(t()) -> fuin_wire:u32().
me(Group) ->
    try
        #{me := Me} = Group,
        Me
    catch
        error:_ -> error(badarg)
    end.

-doc "The members by leaf index, each with its leaf node: the credential and the signature key.".
-spec members(t()) -> [{fuin_wire:u32(), fuin_wire:leaf_node()}].
members(Group) ->
    try
        #{tree := Tree} = Group,
        fuin_tree:members(Tree)
    catch
        error:_ -> error(badarg)
    end.

-doc """
The proposals that wait for a commit, the oldest first, each with the
reference `handle/3` or `propose/3` gave and who sent it: a member by its
leaf, `{external, Index}` or `new_member`, see `t:proposer/0`. They are kept as they came: a commit made here leaves out those that do not hold,
and those the caller names in `leave`.
""".
-spec proposals(t()) -> [{Ref :: binary(), Sender :: proposer(), fuin_wire:proposal()}].
proposals(Group) ->
    try
        #{pending := Pending} = Group,
        Pending
    catch
        error:_ -> error(badarg)
    end.

-doc """
Those who are not members and may still propose to the group, as its
`external_senders` extension lists them. The place in the list, counted from
0, is what `{external, Index}` names. Whether each is who its credential says
is for the caller to check, when it joins and after a commit that changed the
list.
""".
-spec external_senders(t()) -> [fuin_wire:external_sender()].
external_senders(Group) ->
    try
        #{context := #{extensions := Extensions}} = Group,
        {ok, Senders} = outsiders(Extensions),
        Senders
    catch
        error:_ -> error(badarg)
    end.

-doc "The ratchet tree, for whoever hands it to new members outside the Welcome.".
-spec tree(t()) -> fuin_wire:ratchet_tree().
tree(Group) ->
    try
        #{tree := Tree} = Group,
        fuin_tree:to_nodes(Tree)
    catch
        error:_ -> error(badarg)
    end.

-doc "The epoch authenticator, section 8.7: equal for all who are in the same epoch of the group.".
-spec authenticator(t()) -> binary().
authenticator(Group) ->
    try
        #{secrets := #{authentication := Secret}} = Group,
        Secret
    catch
        error:_ -> error(badarg)
    end.

-doc "A secret for use outside MLS, section 8.5, tied to this epoch.".
-spec export(t(), Label :: binary(), Context :: binary(), Length :: pos_integer()) -> binary().
export(Group, Label, Context, Length) ->
    try
        #{suite := Suite, secrets := #{exporter := Secret}} = Group,
        fuin_key_schedule:exporter(Suite, Secret, Label, Context, Length)
    catch
        error:_ -> error(badarg)
    end.

check(true, _) -> ok;
check(false, Reason) -> {error, Reason}.
