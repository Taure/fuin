-module(fuin_framing).
-moduledoc """
Message protection, RFC 9420 section 6.

`sign/5` turns content into signed content for one wire format. It then
travels as a PublicMessage, which adds a membership tag, or as a
PrivateMessage, which encrypts the content under a key from the secret tree
and the sender under a key from the sender data secret. Receiving gives the
signed content back, which is also what the transcript hash takes.

A PrivateMessage is opened in two steps because the sender is only known once
the sender data is decrypted: `open_sender/3` says who sent it, the caller
looks that member's signature key up, and `open_private/6` decrypts and
verifies. The secret tree that comes back has moved only if the message was
authentic.

Checked on receipt: the group and epoch against the group context, who may
send what, the membership tag, the signature, and for a PrivateMessage the
padding.

Left to the caller:

- that the leaf of a sender is a member, and which key belongs to a sender;
- which proposals the group lets an external sender make;
- the confirmation tag of a commit, which belongs to the next epoch;
- duplicates. Within an epoch a PublicMessage can be delivered twice, and a
  member can encrypt another member's signed content again under a fresh
  generation. Both pass every check here.

A secret tree has one owner. Two copies that both send give the same key and
nonce, and then only the four random bytes of the reuse guard stand between
the two messages.
""".

-export([sign/5, public/4, check_public/5, private/5, open_sender/3, open_private/6]).

-export_type([reason/0]).

-doc """
Why `check_public/5` refused a message: application data sent in the clear, a
sender that may not send that content, another group or epoch, a membership
tag that is wrong or missing, or a signature that does not verify.
""".
-type reason() :: application | sender | epoch | membership_tag | signature.

-define(PADDING, 16#FFFF).

-doc """
Signs content that will travel in the given wire format. The signature covers
the group context when the sender is a member or joins by this commit.

A commit comes back without its confirmation tag. Set it before the commit is
sent.

Fails with `badarg` for content that may not travel that way, or that names
another group or epoch than the context.
""".
-spec sign(
    fuin_suite:t(),
    binary(),
    fuin_wire:wire_format(),
    fuin_wire:framed_content(),
    fuin_wire:group_context()
) -> fuin_wire:authenticated_content().
sign(Suite, SignatureKey, Wire, Content, Context) ->
    try
        ok = allowed(Wire, Content),
        ok = current(Content, Context),
        Signature = fuin_crypto:sign_with_label(
            Suite,
            SignatureKey,
            ~"FramedContentTBS",
            fuin_encode:content_tbs(Wire, Content, Context)
        ),
        #{
            wire_format => Wire,
            content => Content,
            auth => #{signature => Signature, confirmation_tag => undefined}
        }
    catch
        error:_ -> error(badarg)
    end.

verified(Suite, PublicKey, Wire, Content, Context, #{signature := Signature}) ->
    fuin_crypto:verify_with_label(
        Suite,
        PublicKey,
        ~"FramedContentTBS",
        fuin_encode:content_tbs(Wire, Content, Context),
        Signature
    ).

%% Section 6: application data is always encrypted, and only a member can
%% encrypt. Sections 6.1 and 12.1.8: someone outside the group proposes, a new
%% member proposes only its own addition or commits, and an external sender
%% never proposes an update or an external init.
allowed(public_message, #{content := {application, _}}) ->
    {error, application};
allowed(_, #{sender := {member, _}, content := _}) ->
    ok;
allowed(public_message, #{sender := {external, _}, content := {proposal, {Type, _}}}) when
    Type =/= update, Type =/= external_init
->
    ok;
allowed(public_message, #{sender := new_member_proposal, content := {proposal, {add, _}}}) ->
    ok;
allowed(public_message, #{sender := new_member_commit, content := {commit, _}}) ->
    ok;
allowed(_, #{sender := _, content := _}) ->
    {error, sender}.

%% Someone outside the group does not sign the group context, so the group and
%% epoch named in the message are all that bind it to this group and epoch.
current(#{group_id := GroupId, epoch := Epoch}, #{group_id := GroupId, epoch := Epoch}) -> ok;
current(#{group_id := _, epoch := _}, #{group_id := _, epoch := _}) -> {error, epoch}.

-doc """
Wraps signed content as a PublicMessage. A member's message gets a membership
tag. Fails with `badarg` for content signed for the other wire format, and for
a commit without its confirmation tag.
""".
-spec public(
    fuin_suite:t(), binary(), fuin_wire:authenticated_content(), fuin_wire:group_context()
) -> fuin_wire:public_message().
public(Suite, MembershipKey, Signed, Context) ->
    try
        #{wire_format := public_message, content := Content, auth := Auth} = Signed,
        ok = allowed(public_message, Content),
        ok = current(Content, Context),
        Tagged = fuin_encode:content_tbm(Content, Auth, Context),
        Tag =
            case Content of
                #{sender := {member, _}} -> fuin_suite:mac(Suite, MembershipKey, Tagged);
                #{sender := _} -> undefined
            end,
        #{content => Content, auth => Auth, membership_tag => Tag}
    catch
        error:_ -> error(badarg)
    end.

-doc """
Checks a received PublicMessage under the key the caller found for its sender,
and gives the signed content back.
""".
-spec check_public(
    fuin_suite:t(), binary(), binary(), fuin_wire:public_message(), fuin_wire:group_context()
) -> {ok, fuin_wire:authenticated_content()} | {error, reason()}.
check_public(Suite, MembershipKey, PublicKey, Message, Context) ->
    try
        #{content := Content, auth := Auth, membership_tag := Tag} = Message,
        maybe
            ok ?= allowed(public_message, Content),
            ok ?= current(Content, Context),
            ok ?= membership(Suite, MembershipKey, Content, Auth, Context, Tag),
            true ?= verified(Suite, PublicKey, public_message, Content, Context, Auth),
            {ok, #{wire_format => public_message, content => Content, auth => Auth}}
        else
            false -> {error, signature};
            {error, Reason} -> {error, Reason}
        end
    catch
        error:_ -> error(badarg)
    end.

membership(Suite, MembershipKey, #{sender := Sender} = Content, Auth, Context, Tag) ->
    case {Sender, Tag} of
        {{member, _}, <<_/binary>>} ->
            Tagged = fuin_encode:content_tbm(Content, Auth, Context),
            case fuin_suite:check_mac(Suite, MembershipKey, Tagged, Tag) of
                true -> ok;
                false -> {error, membership_tag}
            end;
        {{member, _}, _} ->
            {error, membership_tag};
        {_, undefined} ->
            ok;
        {_, _} ->
            {error, membership_tag}
    end.

-doc """
Encrypts signed content from a member as a PrivateMessage, with `Padding` zero
bytes after it, at most 65535. Store the tree that comes back before the
message leaves.

Fails with `badarg` for content signed for the other wire format, for a sender
that is not a leaf of the tree, and for a commit without its confirmation tag.
""".
-spec private(
    fuin_suite:t(),
    fuin_secret_tree:t(),
    binary(),
    fuin_wire:authenticated_content(),
    non_neg_integer()
) -> {fuin_wire:private_message(), fuin_secret_tree:t()}.
private(Suite, Tree, SenderDataSecret, Signed, Padding) ->
    try
        true = is_integer(Padding) andalso Padding >= 0 andalso Padding =< ?PADDING,
        #{wire_format := private_message, content := Content, auth := Auth} = Signed,
        #{
            group_id := GroupId,
            epoch := Epoch,
            sender := {member, Leaf},
            authenticated_data := Data,
            content := {Type, _} = Body
        } = Content,
        {ok, Generation, Key, Nonce, Tree1} = fuin_secret_tree:next(Tree, Leaf, ratchet(Type)),
        Guard = crypto:strong_rand_bytes(4),
        Ciphertext = fuin_suite:seal(
            Suite,
            Key,
            guarded(Nonce, Guard),
            fuin_encode:content_aad(GroupId, Epoch, Type, Data),
            fuin_encode:private_content(Body, Auth, Padding)
        ),
        {SenderKey, SenderNonce} = fuin_key_schedule:sender_data(
            Suite, SenderDataSecret, Ciphertext
        ),
        SenderData = fuin_suite:seal(
            Suite,
            SenderKey,
            SenderNonce,
            fuin_encode:sender_data_aad(GroupId, Epoch, Type),
            fuin_encode:sender_data(#{leaf => Leaf, generation => Generation, reuse_guard => Guard})
        ),
        {
            #{
                group_id => GroupId,
                epoch => Epoch,
                content_type => Type,
                authenticated_data => Data,
                encrypted_sender_data => SenderData,
                ciphertext => Ciphertext
            },
            Tree1
        }
    catch
        error:_ -> error(badarg)
    end.

-doc """
Decrypts who sent a PrivateMessage. The caller must check that the leaf is a
member before going on, and find that member's signature key.
""".
-spec open_sender(fuin_suite:t(), binary(), fuin_wire:private_message()) ->
    {ok, fuin_wire:sender_data()} | {error, decrypt | malformed}.
open_sender(Suite, SenderDataSecret, Message) ->
    try
        #{
            group_id := GroupId,
            epoch := Epoch,
            content_type := Type,
            encrypted_sender_data := Encrypted,
            ciphertext := Ciphertext
        } = Message,
        {Key, Nonce} = fuin_key_schedule:sender_data(Suite, SenderDataSecret, Ciphertext),
        Aad = fuin_encode:sender_data_aad(GroupId, Epoch, Type),
        maybe
            {ok, Plaintext} ?= fuin_suite:open(Suite, Key, Nonce, Aad, Encrypted),
            fuin_decode:sender_data(Plaintext)
        else
            {error, decrypt} -> {error, decrypt}
        end
    catch
        error:_ -> error(badarg)
    end.

-doc """
Decrypts a PrivateMessage, verifies its signature under the sender's key and
gives the signed content back. On any error the caller keeps the tree it had.

A message from an earlier epoch is opened with the tree, the sender data and
the context of that epoch.

`sender` is sender data that names a leaf outside the tree.
""".
-spec open_private(
    fuin_suite:t(),
    fuin_secret_tree:t(),
    fuin_wire:private_message(),
    fuin_wire:sender_data(),
    binary(),
    fuin_wire:group_context()
) ->
    {ok, fuin_wire:authenticated_content(), fuin_secret_tree:t()}
    | {error, epoch | sender | used | too_far | decrypt | malformed | signature}.
open_private(Suite, Tree, Message, SenderData, PublicKey, Context) ->
    try
        #{
            group_id := GroupId,
            epoch := Epoch,
            content_type := Type,
            authenticated_data := Data,
            ciphertext := Ciphertext
        } = Message,
        #{leaf := Leaf, generation := Generation, reuse_guard := Guard} = SenderData,
        maybe
            ok ?= current(Message, Context),
            {ok, Key, Nonce, Tree1} ?=
                fuin_secret_tree:take(Tree, Leaf, ratchet(Type), Generation),
            Aad = fuin_encode:content_aad(GroupId, Epoch, Type, Data),
            {ok, Plaintext} ?= fuin_suite:open(Suite, Key, guarded(Nonce, Guard), Aad, Ciphertext),
            {ok, Body, Auth} ?= fuin_decode:private_content(Type, Plaintext),
            Content = #{
                group_id => GroupId,
                epoch => Epoch,
                sender => {member, Leaf},
                authenticated_data => Data,
                content => Body
            },
            true ?= verified(Suite, PublicKey, private_message, Content, Context, Auth),
            {ok, #{wire_format => private_message, content => Content, auth => Auth}, Tree1}
        else
            false -> {error, signature};
            {error, no_leaf} -> {error, sender};
            {error, Reason} -> {error, Reason}
        end
    catch
        error:_ -> error(badarg)
    end.

ratchet(application) -> application;
ratchet(proposal) -> handshake;
ratchet(commit) -> handshake.

%% The reuse guard is mixed into the first four bytes of the nonce, so a tree
%% restored from an old copy does not repeat a nonce under the same key.
guarded(<<Head:32, Tail/binary>>, <<Guard:32>>) ->
    <<(Head bxor Guard):32, Tail/binary>>.
