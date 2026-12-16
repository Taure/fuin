-module(fuin_framing).
-moduledoc """
Message protection, RFC 9420 section 6.

A message is a `t:fuin_wire:framed_content/0` with a signature. It travels as
a PublicMessage, which adds a membership tag, or as a PrivateMessage, which
encrypts the content under a key from the secret tree and the sender under a
key from the sender data secret.

Receiving checks everything before it hands content back. A PrivateMessage is
opened in two steps because the sender is only known once the sender data is
decrypted: `sender_data/3` says who sent it, the caller looks that member's
signature key up, and `open_private/6` decrypts and verifies. The secret tree
that comes back has moved only if the message was authentic.

The confirmation tag of a commit is not checked here. It belongs to the next
epoch, which the receiver has not computed yet.
""".

-export([sign/5, public/5, check_public/5, private/6, sender_data/3, open_private/6]).

-define(TAG, 16).

-doc """
The signature over a message that will travel in the given wire format. It
covers the group context when the sender is a member or joins by this commit.
""".
-spec sign(
    fuin_suite:t(),
    binary(),
    fuin_wire:wire_format(),
    fuin_wire:framed_content(),
    fuin_wire:group_context()
) -> binary().
sign(Suite, SignatureKey, Wire, Content, Context) ->
    fuin_crypto:sign_with_label(
        Suite, SignatureKey, ~"FramedContentTBS", fuin_encode:content_tbs(Wire, Content, Context)
    ).

verified(Suite, PublicKey, Wire, Content, Context, #{signature := Signature}) ->
    fuin_crypto:verify_with_label(
        Suite,
        PublicKey,
        ~"FramedContentTBS",
        fuin_encode:content_tbs(Wire, Content, Context),
        Signature
    ).

-doc """
Wraps signed content as a PublicMessage. A member's message gets a membership
tag. Application data never travels this way.
""".
-spec public(
    fuin_suite:t(),
    binary(),
    fuin_wire:framed_content(),
    fuin_wire:auth(),
    fuin_wire:group_context()
) -> {ok, fuin_wire:public_message()} | {error, application}.
public(Suite, MembershipKey, Content, Auth, Context) ->
    case Content of
        #{content := {application, _}} ->
            {error, application};
        #{sender := {member, _}} ->
            Tag = fuin_suite:mac(Suite, MembershipKey, tagged(Content, Auth, Context)),
            {ok, #{content => Content, auth => Auth, membership_tag => Tag}};
        #{sender := _} ->
            {ok, #{content => Content, auth => Auth, membership_tag => undefined}}
    end.

-doc """
Checks a received PublicMessage: no application data, the membership tag of a
member, and the signature under the key the caller found for the sender.
""".
-spec check_public(
    fuin_suite:t(), binary(), binary(), fuin_wire:public_message(), fuin_wire:group_context()
) -> ok | {error, application | membership_tag | signature}.
check_public(Suite, MembershipKey, PublicKey, Message, Context) ->
    #{content := Content, auth := Auth, membership_tag := Tag} = Message,
    maybe
        ok ?= allowed(Content),
        ok ?= member(Suite, MembershipKey, Content, Auth, Context, Tag),
        true ?= verified(Suite, PublicKey, public_message, Content, Context, Auth),
        ok
    else
        false -> {error, signature};
        {error, Reason} -> {error, Reason}
    end.

allowed(#{content := {application, _}}) -> {error, application};
allowed(#{content := _}) -> ok.

member(Suite, MembershipKey, #{sender := Sender} = Content, Auth, Context, Tag) ->
    case Sender of
        {member, _} when is_binary(Tag) ->
            Tagged = tagged(Content, Auth, Context),
            case fuin_suite:check_mac(Suite, MembershipKey, Tagged, Tag) of
                true -> ok;
                false -> {error, membership_tag}
            end;
        {member, _} ->
            {error, membership_tag};
        _ ->
            ok
    end.

tagged(#{content := Body} = Content, Auth, Context) ->
    <<
        (fuin_encode:content_tbs(public_message, Content, Context))/binary,
        (fuin_encode:auth(Body, Auth))/binary
    >>.

-doc """
Encrypts signed content from a member as a PrivateMessage, with `Padding` zero
bytes after it. Store the tree that comes back before the message leaves.
""".
-spec private(
    fuin_suite:t(),
    fuin_secret_tree:t(),
    binary(),
    fuin_wire:framed_content(),
    fuin_wire:auth(),
    non_neg_integer()
) -> {fuin_wire:private_message(), fuin_secret_tree:t()}.
private(Suite, Tree, SenderDataSecret, Content, Auth, Padding) ->
    try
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
-spec sender_data(fuin_suite:t(), binary(), fuin_wire:private_message()) ->
    {ok, fuin_wire:sender_data()} | {error, decrypt | malformed}.
sender_data(Suite, SenderDataSecret, Message) ->
    try
        #{
            group_id := GroupId,
            epoch := Epoch,
            content_type := Type,
            encrypted_sender_data := Encrypted,
            ciphertext := Ciphertext
        } = Message,
        maybe
            true ?= byte_size(Ciphertext) >= ?TAG,
            {Key, Nonce} = fuin_key_schedule:sender_data(Suite, SenderDataSecret, Ciphertext),
            Aad = fuin_encode:sender_data_aad(GroupId, Epoch, Type),
            {ok, Plaintext} ?= fuin_suite:open(Suite, Key, Nonce, Aad, Encrypted),
            fuin_decode:sender_data(Plaintext)
        else
            false -> {error, decrypt};
            {error, decrypt} -> {error, decrypt}
        end
    catch
        error:_ -> error(badarg)
    end.

-doc """
Decrypts a PrivateMessage and verifies its signature under the sender's key.
On any error the caller keeps the tree it had.
""".
-spec open_private(
    fuin_suite:t(),
    fuin_secret_tree:t(),
    fuin_wire:private_message(),
    fuin_wire:sender_data(),
    binary(),
    fuin_wire:group_context()
) ->
    {ok, fuin_wire:framed_content(), fuin_wire:auth(), fuin_secret_tree:t()}
    | {error, no_leaf | used | too_far | decrypt | malformed | signature}.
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
            {ok, Content, Auth, Tree1}
        else
            false -> {error, signature};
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
