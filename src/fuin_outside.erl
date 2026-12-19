-module(fuin_outside).
-moduledoc """
Proposals to a group from someone who is not in it, RFC 9420 section 12.1.8.

There are two kinds. An external sender is listed in the `external_senders`
extension of the group, with a signature key and a credential, and proposes
with `propose/6`: a delivery service that removes a member who is gone, say.
Someone who wants in sends an Add for its own key package with `ask/4`.

Neither holds the group. Both need its id and its epoch, which have to come
from somewhere: the signature covers nothing else of the group, so a proposal
is good for any group that has that id, in that epoch, and lists that key.

A member takes these with `fuin_group:handle/3`, and an Add from `ask/4` only
when it is told to.
""".

-export([propose/6, ask/4]).

-export_type([proposal/0]).

-doc """
What an external sender may propose. `{psk, Id}` is an external PSK and
`{resumption, Epoch}` the resumption PSK of an epoch of the group.
""".
-type proposal() ::
    {add, fuin_wire:key_package()}
    | {remove, Leaf :: fuin_wire:u32()}
    | {psk, Id :: binary()}
    | {resumption, Epoch :: fuin_wire:u64()}
    | {extensions, [fuin_wire:extension()]}.

-doc """
A proposal from the external sender at `Index` of the group's
`external_senders` extension, counted from 0, signed with its key.

Fails with `badarg` and nothing else.
""".
-spec propose(
    fuin_suite:t(),
    SignatureKey :: binary(),
    GroupId :: binary(),
    Epoch :: fuin_wire:u64(),
    Index :: fuin_wire:u32(),
    proposal()
) -> fuin_wire:message().
propose(Suite, SignatureKey, GroupId, Epoch, Index, Spec) ->
    try
        sent(Suite, SignatureKey, GroupId, Epoch, {external, Index}, made(Suite, GroupId, Spec))
    catch
        error:_ -> error(badarg)
    end.

-doc """
An Add for the sender's own key package, signed with the key of its leaf.
Keep the key package and its private part: the Welcome is for them.

Fails with `badarg` and nothing else.
""".
-spec ask(
    fuin_wire:key_package(),
    fuin_key_package:private(),
    GroupId :: binary(),
    Epoch :: fuin_wire:u64()
) -> fuin_wire:message().
ask(KeyPackage, Private, GroupId, Epoch) ->
    try
        #{cipher_suite := Id} = KeyPackage,
        #{signature := SignatureKey} = Private,
        {ok, Suite} = fuin_suite:find(Id),
        sent(Suite, SignatureKey, GroupId, Epoch, new_member_proposal, {add, KeyPackage})
    catch
        error:_ -> error(badarg)
    end.

-spec made(fuin_suite:t(), binary(), proposal()) -> fuin_wire:proposal().
made(_, _, {add, KeyPackage}) ->
    {add, KeyPackage};
made(_, _, {remove, Leaf}) ->
    {remove, Leaf};
made(Suite, _, {psk, Id}) when is_binary(Id) ->
    {psk, {external, Id, crypto:strong_rand_bytes(fuin_suite:nh(Suite))}};
made(Suite, GroupId, {resumption, Epoch}) ->
    {psk,
        {resumption, application, GroupId, Epoch, crypto:strong_rand_bytes(fuin_suite:nh(Suite))}};
made(_, _, {extensions, Extensions}) ->
    {group_context_extensions, Extensions}.

%% The signature of someone outside covers the content and no group context,
%% section 6.1. The context here says the group and the epoch and is not
%% signed or sent.
-spec sent(
    fuin_suite:t(),
    binary(),
    binary(),
    fuin_wire:u64(),
    fuin_wire:sender(),
    fuin_wire:proposal()
) -> fuin_wire:message().
sent(#{id := Id} = Suite, SignatureKey, GroupId, Epoch, Sender, Proposal) ->
    true = is_binary(GroupId),
    {ok, Proposal} = fuin_decode:proposal(fuin_encode:proposal(Proposal)),
    Context = #{
        version => 1,
        cipher_suite => Id,
        group_id => GroupId,
        epoch => Epoch,
        tree_hash => <<>>,
        confirmed_transcript_hash => <<>>,
        extensions => []
    },
    Content = #{
        group_id => GroupId,
        epoch => Epoch,
        sender => Sender,
        authenticated_data => <<>>,
        content => {proposal, Proposal}
    },
    Signed = fuin_framing:sign(Suite, SignatureKey, public_message, Content, Context),
    {public_message, fuin_framing:public(Suite, <<>>, Signed, Context)}.
