-module(fuin_encode).
-moduledoc """
Writes the terms of `fuin_wire` as the wire structs of RFC 9420.

A term has one encoding, and it is the one `fuin_decode` reads back. A number
that does not fit its field fails. It is never cut to size.

A tag is written exactly when its struct calls for it: the confirmation tag
with a commit, the membership tag with a member sender. A term that has one
without the other fails.
""".

-export([
    message/1,
    content_tbs/3,
    content_tbm/3,
    authenticated_content/1,
    transcript_input/1,
    content_aad/4,
    private_content/3,
    sender_data_aad/3,
    sender_data/1,
    key_package/1,
    key_package_tbs/1,
    leaf_node/1,
    leaf_node_tbs/2,
    leaf_hash_input/2,
    node_hash_input/3,
    parent_hash_input/3,
    proposal/1,
    psk_id/1,
    commit/1,
    group_context/1,
    group_info/1,
    group_info_tbs/1,
    required_capabilities/1,
    external_senders/1,
    external_sender/1,
    group_secrets/1,
    ratchet_tree/1
]).

-doc "An MLSMessage: the envelope of everything on the wire.".
-spec message(fuin_wire:message()) -> binary().
message({public_message, Message}) -> <<1:16, 1:16, (public_message(Message))/binary>>;
message({private_message, Message}) -> <<1:16, 2:16, (private_message(Message))/binary>>;
message({welcome, Welcome}) -> <<1:16, 3:16, (welcome(Welcome))/binary>>;
message({group_info, GroupInfo}) -> <<1:16, 4:16, (group_info(GroupInfo))/binary>>;
message({key_package, KeyPackage}) -> <<1:16, 5:16, (key_package(KeyPackage))/binary>>.

public_message(#{content := Content, auth := Auth, membership_tag := Tag}) ->
    #{sender := Sender, content := Body} = Content,
    <<
        (framed_content(Content))/binary,
        (auth(Body, Auth))/binary,
        (membership(Sender, Tag))/binary
    >>.

membership({member, _}, Tag) when is_binary(Tag) -> vec(Tag);
membership({external, _}, undefined) -> <<>>;
membership(new_member_proposal, undefined) -> <<>>;
membership(new_member_commit, undefined) -> <<>>.

-doc """
FramedContentTBS, what the signature of a message covers. The group context is
part of it when the sender is a member or joins by this commit.

This and the three functions after it may be handed plaintext, so they fail
with `badarg` and nothing else.
""".
-spec content_tbs(
    fuin_wire:wire_format(), fuin_wire:framed_content(), fuin_wire:group_context()
) -> binary().
content_tbs(Wire, Content, Context) ->
    try
        tbs(Wire, Content, Context)
    catch
        error:_ -> error(badarg)
    end.

tbs(Wire, #{sender := Sender} = Content, Context) ->
    <<
        1:16,
        (wire_format(Wire)):16,
        (framed_content(Content))/binary,
        (signed_context(Sender, Context))/binary
    >>.

signed_context({member, _}, Context) -> group_context(Context);
signed_context(new_member_commit, Context) -> group_context(Context);
signed_context({external, _}, _) -> <<>>;
signed_context(new_member_proposal, _) -> <<>>.

wire_format(public_message) -> 1;
wire_format(private_message) -> 2.

-doc "AuthenticatedContentTBM, what the membership tag of a PublicMessage covers.".
-spec content_tbm(fuin_wire:framed_content(), fuin_wire:auth(), fuin_wire:group_context()) ->
    binary().
content_tbm(Content, Auth, Context) ->
    try
        #{content := Body} = Content,
        <<(tbs(public_message, Content, Context))/binary, (auth(Body, Auth))/binary>>
    catch
        error:_ -> error(badarg)
    end.

-doc "AuthenticatedContent.".
-spec authenticated_content(fuin_wire:authenticated_content()) -> binary().
authenticated_content(Signed) ->
    try
        #{wire_format := Wire, content := #{content := Body} = Content, auth := Auth} = Signed,
        <<(wire_format(Wire)):16, (framed_content(Content))/binary, (auth(Body, Auth))/binary>>
    catch
        error:_ -> error(badarg)
    end.

-doc "ConfirmedTranscriptHashInput: a commit up to and including its signature.".
-spec transcript_input(fuin_wire:authenticated_content()) -> binary().
transcript_input(Signed) ->
    try
        #{
            wire_format := Wire,
            content := #{content := {commit, _}} = Content,
            auth := #{signature := Signature}
        } = Signed,
        <<(wire_format(Wire)):16, (framed_content(Content))/binary, (vec(Signature))/binary>>
    catch
        error:_ -> error(badarg)
    end.

-doc "PrivateContentAAD.".
-spec content_aad(binary(), fuin_wire:u64(), fuin_wire:content_type(), binary()) -> binary().
content_aad(GroupId, Epoch, Type, Data) ->
    <<(sender_data_aad(GroupId, Epoch, Type))/binary, (vec(Data))/binary>>.

-doc "SenderDataAAD.".
-spec sender_data_aad(binary(), fuin_wire:u64(), fuin_wire:content_type()) -> binary().
sender_data_aad(GroupId, Epoch, Type) ->
    <<(vec(GroupId))/binary, (number(64, Epoch))/binary, (content_type(Type))>>.

-doc "The plaintext of the sender data of a PrivateMessage.".
-spec sender_data(fuin_wire:sender_data()) -> binary().
sender_data(#{leaf := Leaf, generation := Generation, reuse_guard := <<Guard:4/binary>>}) ->
    <<(number(32, Leaf))/binary, (number(32, Generation))/binary, Guard/binary>>.

-doc """
PrivateMessageContent with `Padding` zero bytes after it. Takes plaintext, so
it fails with `badarg` and nothing else.
""".
-spec private_content(fuin_wire:content(), fuin_wire:auth(), non_neg_integer()) -> binary().
private_content(Body, Auth, Padding) ->
    try
        <<(body(Body))/binary, (auth(Body, Auth))/binary, 0:(Padding * 8)>>
    catch
        error:_ -> error(badarg)
    end.

body({application, Data}) -> vec(Data);
body({proposal, Proposal}) -> proposal(Proposal);
body({commit, Commit}) -> commit(Commit).

framed_content(#{
    group_id := GroupId,
    epoch := Epoch,
    sender := Sender,
    authenticated_data := Data,
    content := Content
}) ->
    <<
        (vec(GroupId))/binary,
        (number(64, Epoch))/binary,
        (sender(Sender))/binary,
        (vec(Data))/binary,
        (content(Content))/binary
    >>.

sender({member, Leaf}) -> <<1, (number(32, Leaf))/binary>>;
sender({external, Index}) -> <<2, (number(32, Index))/binary>>;
sender(new_member_proposal) -> <<3>>;
sender(new_member_commit) -> <<4>>.

content({Type, _} = Body) -> <<(content_type(Type)), (body(Body))/binary>>.

%% FramedContentAuthData. The body says whether a confirmation tag belongs.
auth(Body, #{signature := Signature, confirmation_tag := Tag}) ->
    <<(vec(Signature))/binary, (confirmation(Body, Tag))/binary>>.

confirmation({commit, _}, Tag) when is_binary(Tag) -> vec(Tag);
confirmation({application, _}, undefined) -> <<>>;
confirmation({proposal, _}, undefined) -> <<>>.

private_message(#{
    group_id := GroupId,
    epoch := Epoch,
    content_type := Type,
    authenticated_data := Data,
    encrypted_sender_data := SenderData,
    ciphertext := Ciphertext
}) ->
    <<
        (vec(GroupId))/binary,
        (number(64, Epoch))/binary,
        (content_type(Type)),
        (vec(Data))/binary,
        (vec(SenderData))/binary,
        (vec(Ciphertext))/binary
    >>.

content_type(application) -> 1;
content_type(proposal) -> 2;
content_type(commit) -> 3.

welcome(#{cipher_suite := Suite, secrets := Secrets, encrypted_group_info := GroupInfo}) ->
    <<
        (number(16, Suite))/binary,
        (many([encrypted_secrets(S) || S <- Secrets]))/binary,
        (vec(GroupInfo))/binary
    >>.

encrypted_secrets(#{new_member := NewMember, encrypted_group_secrets := Ciphertext}) ->
    <<(vec(NewMember))/binary, (hpke_ciphertext(Ciphertext))/binary>>.

hpke_ciphertext({KemOutput, Ciphertext}) ->
    <<(vec(KemOutput))/binary, (vec(Ciphertext))/binary>>.

-doc "A GroupInfo without the MLSMessage around it: what a Welcome holds encrypted.".
-spec group_info(fuin_wire:group_info()) -> binary().
group_info(#{signature := Signature} = GroupInfo) ->
    <<(group_info_tbs(GroupInfo))/binary, (vec(Signature))/binary>>.

-doc "GroupInfoTBS, what the signature of a GroupInfo covers.".
-spec group_info_tbs(fuin_wire:group_info()) -> binary().
group_info_tbs(#{
    group_context := Context,
    extensions := Extensions,
    confirmation_tag := Tag,
    signer := Signer
}) ->
    <<
        (group_context(Context))/binary,
        (extensions(Extensions))/binary,
        (vec(Tag))/binary,
        (number(32, Signer))/binary
    >>.

-doc "The data of a required_capabilities extension.".
-spec required_capabilities(fuin_wire:required()) -> binary().
required_capabilities(#{
    extensions := Extensions, proposals := Proposals, credentials := Credentials
}) ->
    <<
        (numbers(16, Extensions))/binary,
        (numbers(16, Proposals))/binary,
        (numbers(16, Credentials))/binary
    >>.

-doc """
The data of an external_senders extension, type 5: put `{5, Data}` in the
extensions of a group to let those senders propose from outside.
""".
-spec external_senders([fuin_wire:external_sender()]) -> binary().
external_senders(Senders) ->
    many([external_sender(Sender) || Sender <- Senders]).

-doc "One entry of an external_senders extension.".
-spec external_sender(fuin_wire:external_sender()) -> binary().
external_sender(#{signature_key := Key, credential := Credential}) ->
    <<(vec(Key))/binary, (credential(Credential))/binary>>.

-doc "A GroupContext.".
-spec group_context(fuin_wire:group_context()) -> binary().
group_context(#{
    version := 1,
    cipher_suite := Suite,
    group_id := GroupId,
    epoch := Epoch,
    tree_hash := TreeHash,
    confirmed_transcript_hash := Transcript,
    extensions := Extensions
}) ->
    <<
        1:16,
        (number(16, Suite))/binary,
        (vec(GroupId))/binary,
        (number(64, Epoch))/binary,
        (vec(TreeHash))/binary,
        (vec(Transcript))/binary,
        (extensions(Extensions))/binary
    >>.

extensions(Extensions) ->
    many([<<(number(16, Type))/binary, (vec(Data))/binary>> || {Type, Data} <:- Extensions]).

-doc "A KeyPackage on its own, without the MLSMessage around it.".
-spec key_package(fuin_wire:key_package()) -> binary().
key_package(#{signature := Signature} = KeyPackage) ->
    <<(key_package_tbs(KeyPackage))/binary, (vec(Signature))/binary>>.

-doc "KeyPackageTBS, what the signature of a key package covers.".
-spec key_package_tbs(fuin_wire:key_package()) -> binary().
key_package_tbs(#{
    version := Version,
    cipher_suite := Suite,
    init_key := InitKey,
    leaf_node := Leaf,
    extensions := Extensions
}) ->
    <<
        (number(16, Version))/binary,
        (number(16, Suite))/binary,
        (vec(InitKey))/binary,
        (leaf_node(Leaf))/binary,
        (extensions(Extensions))/binary
    >>.

-doc "A LeafNode.".
-spec leaf_node(fuin_wire:leaf_node()) -> binary().
leaf_node(#{signature := Signature} = Leaf) ->
    <<(leaf_fields(Leaf))/binary, (vec(Signature))/binary>>.

-doc """
LeafNodeTBS, what the signature of a leaf node covers. A leaf that was made
for a group, by an update or a commit, is bound to the group and to its place
in the tree. A leaf from a key package is not, and the binding is ignored.
""".
-spec leaf_node_tbs(fuin_wire:leaf_node(), fuin_leaf_node:binding()) -> binary().
leaf_node_tbs(#{source := Source} = Leaf, Binding) ->
    <<(leaf_fields(Leaf))/binary, (bound(Source, Binding))/binary>>.

bound({key_package, _, _}, _) ->
    <<>>;
bound(_, {GroupId, Leaf}) ->
    <<(vec(GroupId))/binary, (number(32, Leaf))/binary>>.

leaf_fields(#{
    encryption_key := EncryptionKey,
    signature_key := SignatureKey,
    credential := Credential,
    capabilities := Capabilities,
    source := Source,
    extensions := Extensions
}) ->
    <<
        (vec(EncryptionKey))/binary,
        (vec(SignatureKey))/binary,
        (credential(Credential))/binary,
        (capabilities(Capabilities))/binary,
        (source(Source))/binary,
        (extensions(Extensions))/binary
    >>.

-doc "TreeHashInput for a leaf. A blank leaf is `undefined`.".
-spec leaf_hash_input(fuin_wire:u32(), fuin_wire:leaf_node() | undefined) -> binary().
leaf_hash_input(Index, undefined) ->
    <<1, (number(32, Index))/binary, 0>>;
leaf_hash_input(Index, Leaf) ->
    <<1, (number(32, Index))/binary, 1, (leaf_node(Leaf))/binary>>.

-doc "TreeHashInput for a parent, over the tree hashes of its two children.".
-spec node_hash_input(fuin_wire:parent_node() | undefined, binary(), binary()) -> binary().
node_hash_input(undefined, Left, Right) ->
    <<2, 0, (vec(Left))/binary, (vec(Right))/binary>>;
node_hash_input(Parent, Left, Right) ->
    <<2, 1, (parent_node(Parent))/binary, (vec(Left))/binary, (vec(Right))/binary>>.

-doc "ParentHashInput, section 7.9.".
-spec parent_hash_input(binary(), binary(), binary()) -> binary().
parent_hash_input(EncryptionKey, ParentHash, SiblingHash) ->
    <<(vec(EncryptionKey))/binary, (vec(ParentHash))/binary, (vec(SiblingHash))/binary>>.

credential({basic, Identity}) ->
    <<1:16, (vec(Identity))/binary>>;
credential({x509, Certificates}) ->
    <<2:16, (many([vec(C) || C <- Certificates]))/binary>>.

capabilities(#{
    versions := Versions,
    cipher_suites := Suites,
    extensions := Extensions,
    proposals := Proposals,
    credentials := Credentials
}) ->
    <<
        (numbers(16, Versions))/binary,
        (numbers(16, Suites))/binary,
        (numbers(16, Extensions))/binary,
        (numbers(16, Proposals))/binary,
        (numbers(16, Credentials))/binary
    >>.

source({key_package, NotBefore, NotAfter}) ->
    <<1, (number(64, NotBefore))/binary, (number(64, NotAfter))/binary>>;
source(update) ->
    <<2>>;
source({commit, ParentHash}) ->
    <<3, (vec(ParentHash))/binary>>.

-doc "A Proposal.".
-spec proposal(fuin_wire:proposal()) -> binary().
proposal({add, KeyPackage}) ->
    <<1:16, (key_package(KeyPackage))/binary>>;
proposal({update, Leaf}) ->
    <<2:16, (leaf_node(Leaf))/binary>>;
proposal({remove, Leaf}) ->
    <<3:16, (number(32, Leaf))/binary>>;
proposal({psk, Id}) ->
    <<4:16, (psk_id(Id))/binary>>;
proposal(
    {reinit, #{
        group_id := GroupId, version := Version, cipher_suite := Suite, extensions := Extensions
    }}
) ->
    <<
        5:16,
        (vec(GroupId))/binary,
        (number(16, Version))/binary,
        (number(16, Suite))/binary,
        (extensions(Extensions))/binary
    >>;
proposal({external_init, KemOutput}) ->
    <<6:16, (vec(KemOutput))/binary>>;
proposal({group_context_extensions, Extensions}) ->
    <<7:16, (extensions(Extensions))/binary>>.

-doc "A PreSharedKeyID.".
-spec psk_id(fuin_wire:psk_id()) -> binary().
psk_id({external, Id, Nonce}) ->
    <<1, (vec(Id))/binary, (vec(Nonce))/binary>>;
psk_id({resumption, Usage, GroupId, Epoch, Nonce}) ->
    <<2, (usage(Usage)), (vec(GroupId))/binary, (number(64, Epoch))/binary, (vec(Nonce))/binary>>.

usage(application) -> 1;
usage(reinit) -> 2;
usage(branch) -> 3.

-doc "A Commit.".
-spec commit(fuin_wire:commit()) -> binary().
commit(#{proposals := Proposals, path := Path}) ->
    <<(many([proposal_or_ref(P) || P <- Proposals]))/binary, (update_path(Path))/binary>>.

proposal_or_ref({proposal, Proposal}) -> <<1, (proposal(Proposal))/binary>>;
proposal_or_ref({reference, Reference}) -> <<2, (vec(Reference))/binary>>.

update_path(undefined) ->
    <<0>>;
update_path(#{leaf_node := Leaf, nodes := Nodes}) ->
    <<1, (leaf_node(Leaf))/binary, (many([path_node(N) || N <- Nodes]))/binary>>.

path_node(#{encryption_key := EncryptionKey, encrypted_path_secret := Secrets}) ->
    <<(vec(EncryptionKey))/binary, (many([hpke_ciphertext(S) || S <- Secrets]))/binary>>.

-doc """
Takes a secret, so it fails with `badarg` and nothing else for a term of the
wrong shape.
""".
-spec group_secrets(fuin_wire:group_secrets()) -> binary().
group_secrets(Secrets) ->
    try
        #{joiner_secret := Joiner, path_secret := Path, psks := Psks} = Secrets,
        <<
            (vec(Joiner))/binary,
            (path_secret(Path))/binary,
            (many([psk_id(P) || P <- Psks]))/binary
        >>
    catch
        error:_ -> error(badarg)
    end.

path_secret(undefined) -> <<0>>;
path_secret(Secret) -> <<1, (vec(Secret))/binary>>.

-doc "The data of a ratchet_tree extension.".
-spec ratchet_tree(fuin_wire:ratchet_tree()) -> binary().
ratchet_tree(Nodes) ->
    many([tree_node(N) || N <- Nodes]).

tree_node(undefined) -> <<0>>;
tree_node({leaf, Leaf}) -> <<1, 1, (leaf_node(Leaf))/binary>>;
tree_node({parent, Parent}) -> <<1, 2, (parent_node(Parent))/binary>>.

parent_node(#{
    encryption_key := EncryptionKey, parent_hash := ParentHash, unmerged_leaves := Unmerged
}) ->
    <<(vec(EncryptionKey))/binary, (vec(ParentHash))/binary, (numbers(32, Unmerged))/binary>>.

vec(Bytes) -> fuin_codec:encode_vec(Bytes).

many(Encoded) -> vec(list_to_binary(Encoded)).

numbers(Bits, Numbers) -> many([number(Bits, N) || N <- Numbers]).

number(Bits, N) when is_integer(N), N >= 0, N < 1 bsl Bits -> <<N:Bits>>.
