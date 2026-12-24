-module(fuin_decode).
-moduledoc """
Reads the wire structs of RFC 9420 into the terms of `fuin_wire`.

Every function takes untrusted bytes and returns `{ok, Term}` or
`{error, malformed}`. None raises. Each takes the whole input: bytes left over
after the struct are malformed, so nothing unsigned can ride behind a struct.

Reading is strict. A length that is not minimal, an enum value this module
does not know, an optional that is neither 0 nor 1, and a list whose bytes do
not divide into its items are all malformed. So an input that is accepted has
one encoding, and `fuin_encode` gives back the bytes that were read. That is
what lets a signature be checked over a struct that was decoded and encoded
again.

A term shares memory with the input it was read from: one field kept alive
keeps the whole input alive, so copy what goes into long-lived state with
`binary:copy/1`. `group_secrets/1` is the exception and copies what it
returns, so that the decrypted plaintext can be dropped.

Reading is linear in the input, about half a microsecond a byte, but the terms
are large: up to 60 times the input kept, and 100 times while reading. Limit
the size of the input.
""".

-export([
    message/1,
    authenticated_content/1,
    private_content/2,
    sender_data/1,
    key_package/1,
    leaf_node/1,
    proposal/1,
    psk_id/1,
    commit/1,
    group_context/1,
    group_info/1,
    group_secrets/1,
    ratchet_tree/1,
    ratchet_tree/2,
    required_capabilities/1,
    external_senders/1,
    external_sender/1
]).

-export_type([whole/1]).

-doc "The result of reading a whole input: the term, or `{error, malformed}`.".
-type whole(T) :: {ok, T} | {error, malformed}.
-type result(T) :: {ok, T, Rest :: binary()} | {error, malformed}.

-doc "An MLSMessage: the envelope of everything on the wire. A version other than 1 is malformed.".
-spec message(binary()) -> whole(fuin_wire:message()).
message(Bin) -> whole(read_message(Bin)).

-doc "AuthenticatedContent.".
-spec authenticated_content(binary()) -> whole(fuin_wire:authenticated_content()).
authenticated_content(Bin) -> whole(read_authenticated_content(Bin)).

-doc "A KeyPackage on its own, without the MLSMessage around it.".
-spec key_package(binary()) -> whole(fuin_wire:key_package()).
key_package(Bin) -> whole(read_key_package(Bin)).

-doc "A LeafNode.".
-spec leaf_node(binary()) -> whole(fuin_wire:leaf_node()).
leaf_node(Bin) -> whole(read_leaf_node(Bin)).

-doc "A Proposal.".
-spec proposal(binary()) -> whole(fuin_wire:proposal()).
proposal(Bin) -> whole(read_proposal(Bin)).

-doc "A PreSharedKeyID.".
-spec psk_id(binary()) -> whole(fuin_wire:psk_id()).
psk_id(Bin) -> whole(read_psk_id(Bin)).

-doc "A Commit.".
-spec commit(binary()) -> whole(fuin_wire:commit()).
commit(Bin) -> whole(read_commit(Bin)).

-doc "A GroupContext.".
-spec group_context(binary()) -> whole(fuin_wire:group_context()).
group_context(Bin) -> whole(read_group_context(Bin)).

-doc "A GroupInfo without the MLSMessage around it: what a Welcome holds encrypted.".
-spec group_info(binary()) -> whole(fuin_wire:group_info()).
group_info(Bin) -> whole(read_group_info(Bin)).

-doc """
The result is a secret, see ADR 0002. Its binaries are copies, so nothing in
it keeps the plaintext alive.
""".
-spec group_secrets(binary()) -> whole(fuin_wire:group_secrets()).
group_secrets(Bin) ->
    case whole(read_group_secrets(Bin)) of
        {ok, #{joiner_secret := Joiner, path_secret := Path, psks := Psks}} ->
            {ok, #{
                joiner_secret => binary:copy(Joiner),
                path_secret => copied(Path),
                psks => [copied(Psk) || Psk <- Psks]
            }};
        {error, malformed} ->
            {error, malformed}
    end.

copied(undefined) ->
    undefined;
copied({external, Id, Nonce}) ->
    {external, binary:copy(Id), binary:copy(Nonce)};
copied({resumption, Usage, GroupId, Epoch, Nonce}) ->
    {resumption, Usage, binary:copy(GroupId), Epoch, binary:copy(Nonce)};
copied(Secret) ->
    binary:copy(Secret).

-doc "The data of a ratchet_tree extension, with no limit on the nodes: see `ratchet_tree/2`.".
-spec ratchet_tree(binary()) -> whole(fuin_wire:ratchet_tree()).
ratchet_tree(Bin) -> whole(read_ratchet_tree(Bin)).

-doc """
A tree of at most `Limit` nodes. A blank node is one byte, so the size of the
input says little about the size of the tree, and this stops reading at the
limit.
""".
-spec ratchet_tree(binary(), non_neg_integer()) ->
    whole(fuin_wire:ratchet_tree()) | {error, too_large}.
ratchet_tree(Bin, Limit) ->
    case vec(Bin) of
        {ok, Body, <<>>} -> limited(Body, Limit);
        _ -> {error, malformed}
    end.

-spec limited(binary(), integer()) -> whole(fuin_wire:ratchet_tree()) | {error, too_large}.
limited(<<>>, _) ->
    {ok, []};
limited(_, Left) when Left =< 0 ->
    {error, too_large};
limited(Bin, Left) ->
    maybe
        {ok, Node, Rest} ?= optional_node(Bin),
        {ok, Nodes} ?= limited(Rest, Left - 1),
        {ok, [Node | Nodes]}
    else
        {error, Reason} -> {error, Reason}
    end.

-doc "The data of a required_capabilities extension.".
-spec required_capabilities(binary()) -> whole(fuin_wire:required()).
required_capabilities(Bin0) ->
    maybe
        {ok, Extensions, Bin1} ?= numbers(16, Bin0),
        {ok, Proposals, Bin2} ?= numbers(16, Bin1),
        {ok, Credentials, <<>>} ?= numbers(16, Bin2),
        {ok, #{extensions => Extensions, proposals => Proposals, credentials => Credentials}}
    else
        _ -> {error, malformed}
    end.

-doc "The data of an external_senders extension.".
-spec external_senders(binary()) -> whole([fuin_wire:external_sender()]).
external_senders(Bin) ->
    whole(many(fun listed/1, Bin)).

-doc "One entry of an external_senders extension.".
-spec external_sender(binary()) -> whole(fuin_wire:external_sender()).
external_sender(Bin) ->
    whole(listed(Bin)).

listed(Bin0) ->
    maybe
        {ok, Key, Bin1} ?= vec(Bin0),
        {ok, Credential, Rest} ?= credential(Bin1),
        {ok, #{signature_key => Key, credential => Credential}, Rest}
    else
        _ -> {error, malformed}
    end.

-spec whole(result(T)) -> whole(T).
whole({ok, Value, <<>>}) -> {ok, Value};
whole(_) -> {error, malformed}.

read_message(<<1:16, 1:16, Bin/binary>>) -> tagged(public_message, public_message(Bin));
read_message(<<1:16, 2:16, Bin/binary>>) -> tagged(private_message, private_message(Bin));
read_message(<<1:16, 3:16, Bin/binary>>) -> tagged(welcome, welcome(Bin));
read_message(<<1:16, 4:16, Bin/binary>>) -> tagged(group_info, read_group_info(Bin));
read_message(<<1:16, 5:16, Bin/binary>>) -> tagged(key_package, read_key_package(Bin));
read_message(_) -> {error, malformed}.

read_authenticated_content(<<Number:16, Bin0/binary>>) ->
    maybe
        {ok, Wire} ?= wire_format(Number),
        {ok, #{content := Body} = Content, Bin1} ?= framed_content(Bin0),
        {ok, Auth, Rest} ?= auth(Body, Bin1),
        {ok, #{wire_format => Wire, content => Content, auth => Auth}, Rest}
    else
        _ -> {error, malformed}
    end;
read_authenticated_content(_) ->
    {error, malformed}.

wire_format(1) -> {ok, public_message};
wire_format(2) -> {ok, private_message};
wire_format(_) -> {error, malformed}.

-doc """
The plaintext of a PrivateMessage: the content, its signature, and padding
that must be all zero.
""".
-spec private_content(fuin_wire:content_type(), binary()) ->
    {ok, fuin_wire:content(), fuin_wire:auth()} | {error, malformed}.
private_content(Type, Bin0) ->
    maybe
        {ok, Body, Bin1} ?= body(Type, Bin0),
        {ok, Auth, Padding} ?= auth(Body, Bin1),
        true ?= Padding =:= <<0:(bit_size(Padding))>>,
        {ok, Body, Auth}
    else
        _ -> {error, malformed}
    end.

-doc "The plaintext of the sender data of a PrivateMessage.".
-spec sender_data(binary()) -> {ok, fuin_wire:sender_data()} | {error, malformed}.
sender_data(<<Leaf:32, Generation:32, Guard:4/binary>>) ->
    {ok, #{leaf => Leaf, generation => Generation, reuse_guard => Guard}};
sender_data(_) ->
    {error, malformed}.

public_message(Bin0) ->
    maybe
        {ok, #{sender := Sender, content := Body} = Content, Bin1} ?= framed_content(Bin0),
        {ok, Auth, Bin2} ?= auth(Body, Bin1),
        {ok, Tag, Rest} ?= membership(Sender, Bin2),
        {ok, #{content => Content, auth => Auth, membership_tag => Tag}, Rest}
    else
        _ -> {error, malformed}
    end.

membership({member, _}, Bin) -> vec(Bin);
membership(_, Bin) -> {ok, undefined, Bin}.

framed_content(Bin0) ->
    maybe
        {ok, GroupId, <<Epoch:64, Bin1/binary>>} ?= vec(Bin0),
        {ok, Sender, Bin2} ?= sender(Bin1),
        {ok, Data, Bin3} ?= vec(Bin2),
        {ok, Content, Rest} ?= content(Bin3),
        {ok,
            #{
                group_id => GroupId,
                epoch => Epoch,
                sender => Sender,
                authenticated_data => Data,
                content => Content
            },
            Rest}
    else
        _ -> {error, malformed}
    end.

sender(<<1, Leaf:32, Rest/binary>>) -> {ok, {member, Leaf}, Rest};
sender(<<2, Index:32, Rest/binary>>) -> {ok, {external, Index}, Rest};
sender(<<3, Rest/binary>>) -> {ok, new_member_proposal, Rest};
sender(<<4, Rest/binary>>) -> {ok, new_member_commit, Rest};
sender(_) -> {error, malformed}.

content(<<Byte, Bin/binary>>) ->
    maybe
        {ok, Type} ?= content_type(Byte),
        body(Type, Bin)
    else
        _ -> {error, malformed}
    end;
content(_) ->
    {error, malformed}.

body(application, Bin) -> tagged(application, vec(Bin));
body(proposal, Bin) -> tagged(proposal, read_proposal(Bin));
body(commit, Bin) -> tagged(commit, read_commit(Bin)).

auth(Body, Bin0) ->
    maybe
        {ok, Signature, Bin1} ?= vec(Bin0),
        {ok, Tag, Rest} ?= confirmation(Body, Bin1),
        {ok, #{signature => Signature, confirmation_tag => Tag}, Rest}
    else
        _ -> {error, malformed}
    end.

confirmation({commit, _}, Bin) -> vec(Bin);
confirmation(_, Bin) -> {ok, undefined, Bin}.

private_message(Bin0) ->
    maybe
        {ok, GroupId, <<Epoch:64, Type, Bin1/binary>>} ?= vec(Bin0),
        {ok, ContentType} ?= content_type(Type),
        {ok, Data, Bin2} ?= vec(Bin1),
        {ok, SenderData, Bin3} ?= vec(Bin2),
        {ok, Ciphertext, Rest} ?= vec(Bin3),
        {ok,
            #{
                group_id => GroupId,
                epoch => Epoch,
                content_type => ContentType,
                authenticated_data => Data,
                encrypted_sender_data => SenderData,
                ciphertext => Ciphertext
            },
            Rest}
    else
        _ -> {error, malformed}
    end.

content_type(1) -> {ok, application};
content_type(2) -> {ok, proposal};
content_type(3) -> {ok, commit};
content_type(_) -> {error, malformed}.

welcome(<<Suite:16, Bin0/binary>>) ->
    maybe
        {ok, Secrets, Bin1} ?= many(fun encrypted_secrets/1, Bin0),
        {ok, GroupInfo, Rest} ?= vec(Bin1),
        {ok, #{cipher_suite => Suite, secrets => Secrets, encrypted_group_info => GroupInfo}, Rest}
    else
        _ -> {error, malformed}
    end;
welcome(_) ->
    {error, malformed}.

encrypted_secrets(Bin0) ->
    maybe
        {ok, NewMember, Bin1} ?= vec(Bin0),
        {ok, Ciphertext, Rest} ?= hpke_ciphertext(Bin1),
        {ok, #{new_member => NewMember, encrypted_group_secrets => Ciphertext}, Rest}
    else
        _ -> {error, malformed}
    end.

hpke_ciphertext(Bin0) ->
    maybe
        {ok, KemOutput, Bin1} ?= vec(Bin0),
        {ok, Ciphertext, Rest} ?= vec(Bin1),
        {ok, {KemOutput, Ciphertext}, Rest}
    else
        _ -> {error, malformed}
    end.

read_group_info(Bin0) ->
    maybe
        {ok, Context, Bin1} ?= read_group_context(Bin0),
        {ok, Extensions, Bin2} ?= extensions(Bin1),
        {ok, Tag, <<Signer:32, Bin3/binary>>} ?= vec(Bin2),
        {ok, Signature, Rest} ?= vec(Bin3),
        {ok,
            #{
                group_context => Context,
                extensions => Extensions,
                confirmation_tag => Tag,
                signer => Signer,
                signature => Signature
            },
            Rest}
    else
        _ -> {error, malformed}
    end.

read_group_context(<<1:16, Suite:16, Bin0/binary>>) ->
    maybe
        {ok, GroupId, <<Epoch:64, Bin1/binary>>} ?= vec(Bin0),
        {ok, TreeHash, Bin2} ?= vec(Bin1),
        {ok, Transcript, Bin3} ?= vec(Bin2),
        {ok, Extensions, Rest} ?= extensions(Bin3),
        {ok,
            #{
                version => 1,
                cipher_suite => Suite,
                group_id => GroupId,
                epoch => Epoch,
                tree_hash => TreeHash,
                confirmed_transcript_hash => Transcript,
                extensions => Extensions
            },
            Rest}
    else
        _ -> {error, malformed}
    end;
read_group_context(_) ->
    {error, malformed}.

%% A list of extensions holds each type at most once, section 13.4.
extensions(Bin) ->
    maybe
        {ok, Extensions, Rest} ?= many(fun extension/1, Bin),
        Types = [Type || {Type, _} <:- Extensions],
        true ?= length(lists:usort(Types)) =:= length(Types),
        {ok, Extensions, Rest}
    else
        _ -> {error, malformed}
    end.

extension(<<Type:16, Bin/binary>>) ->
    maybe
        {ok, Data, Rest} ?= vec(Bin),
        {ok, {Type, Data}, Rest}
    else
        _ -> {error, malformed}
    end;
extension(_) ->
    {error, malformed}.

read_key_package(<<Version:16, Suite:16, Bin0/binary>>) ->
    maybe
        {ok, InitKey, Bin1} ?= vec(Bin0),
        {ok, Leaf, Bin2} ?= read_leaf_node(Bin1),
        {ok, Extensions, Bin3} ?= extensions(Bin2),
        {ok, Signature, Rest} ?= vec(Bin3),
        {ok,
            #{
                version => Version,
                cipher_suite => Suite,
                init_key => InitKey,
                leaf_node => Leaf,
                extensions => Extensions,
                signature => Signature
            },
            Rest}
    else
        _ -> {error, malformed}
    end;
read_key_package(_) ->
    {error, malformed}.

read_leaf_node(Bin0) ->
    maybe
        {ok, EncryptionKey, Bin1} ?= vec(Bin0),
        {ok, SignatureKey, Bin2} ?= vec(Bin1),
        {ok, Credential, Bin3} ?= credential(Bin2),
        {ok, Capabilities, Bin4} ?= capabilities(Bin3),
        {ok, Source, Bin5} ?= source(Bin4),
        {ok, Extensions, Bin6} ?= extensions(Bin5),
        {ok, Signature, Rest} ?= vec(Bin6),
        {ok,
            #{
                encryption_key => EncryptionKey,
                signature_key => SignatureKey,
                credential => Credential,
                capabilities => Capabilities,
                source => Source,
                extensions => Extensions,
                signature => Signature
            },
            Rest}
    else
        _ -> {error, malformed}
    end.

credential(<<1:16, Bin/binary>>) -> tagged(basic, vec(Bin));
credential(<<2:16, Bin/binary>>) -> tagged(x509, many(fun vec/1, Bin));
credential(_) -> {error, malformed}.

capabilities(Bin0) ->
    maybe
        {ok, Versions, Bin1} ?= numbers(16, Bin0),
        {ok, Suites, Bin2} ?= numbers(16, Bin1),
        {ok, Extensions, Bin3} ?= numbers(16, Bin2),
        {ok, Proposals, Bin4} ?= numbers(16, Bin3),
        {ok, Credentials, Rest} ?= numbers(16, Bin4),
        {ok,
            #{
                versions => Versions,
                cipher_suites => Suites,
                extensions => Extensions,
                proposals => Proposals,
                credentials => Credentials
            },
            Rest}
    else
        _ -> {error, malformed}
    end.

source(<<1, NotBefore:64, NotAfter:64, Rest/binary>>) ->
    {ok, {key_package, NotBefore, NotAfter}, Rest};
source(<<2, Rest/binary>>) ->
    {ok, update, Rest};
source(<<3, Bin/binary>>) ->
    tagged(commit, vec(Bin));
source(_) ->
    {error, malformed}.

read_proposal(<<1:16, Bin/binary>>) -> tagged(add, read_key_package(Bin));
read_proposal(<<2:16, Bin/binary>>) -> tagged(update, read_leaf_node(Bin));
read_proposal(<<3:16, Leaf:32, Rest/binary>>) -> {ok, {remove, Leaf}, Rest};
read_proposal(<<4:16, Bin/binary>>) -> tagged(psk, read_psk_id(Bin));
read_proposal(<<5:16, Bin/binary>>) -> tagged(reinit, reinit(Bin));
read_proposal(<<6:16, Bin/binary>>) -> tagged(external_init, vec(Bin));
read_proposal(<<7:16, Bin/binary>>) -> tagged(group_context_extensions, extensions(Bin));
read_proposal(_) -> {error, malformed}.

reinit(Bin0) ->
    maybe
        {ok, GroupId, <<Version:16, Suite:16, Bin1/binary>>} ?= vec(Bin0),
        {ok, Extensions, Rest} ?= extensions(Bin1),
        {ok,
            #{
                group_id => GroupId,
                version => Version,
                cipher_suite => Suite,
                extensions => Extensions
            },
            Rest}
    else
        _ -> {error, malformed}
    end.

read_psk_id(<<1, Bin0/binary>>) ->
    maybe
        {ok, Id, Bin1} ?= vec(Bin0),
        {ok, Nonce, Rest} ?= vec(Bin1),
        {ok, {external, Id, Nonce}, Rest}
    else
        _ -> {error, malformed}
    end;
read_psk_id(<<2, Byte, Bin0/binary>>) ->
    maybe
        {ok, Usage} ?= usage(Byte),
        {ok, GroupId, <<Epoch:64, Bin1/binary>>} ?= vec(Bin0),
        {ok, Nonce, Rest} ?= vec(Bin1),
        {ok, {resumption, Usage, GroupId, Epoch, Nonce}, Rest}
    else
        _ -> {error, malformed}
    end;
read_psk_id(_) ->
    {error, malformed}.

usage(1) -> {ok, application};
usage(2) -> {ok, reinit};
usage(3) -> {ok, branch};
usage(_) -> {error, malformed}.

read_commit(Bin0) ->
    maybe
        {ok, Proposals, Bin1} ?= many(fun proposal_or_ref/1, Bin0),
        {ok, Path, Rest} ?= optional(fun update_path/1, Bin1),
        {ok, #{proposals => Proposals, path => Path}, Rest}
    else
        _ -> {error, malformed}
    end.

proposal_or_ref(<<1, Bin/binary>>) -> tagged(proposal, read_proposal(Bin));
proposal_or_ref(<<2, Bin/binary>>) -> tagged(reference, vec(Bin));
proposal_or_ref(_) -> {error, malformed}.

update_path(Bin0) ->
    maybe
        {ok, Leaf, Bin1} ?= read_leaf_node(Bin0),
        {ok, Nodes, Rest} ?= many(fun path_node/1, Bin1),
        {ok, #{leaf_node => Leaf, nodes => Nodes}, Rest}
    else
        _ -> {error, malformed}
    end.

path_node(Bin0) ->
    maybe
        {ok, EncryptionKey, Bin1} ?= vec(Bin0),
        {ok, Secrets, Rest} ?= many(fun hpke_ciphertext/1, Bin1),
        {ok, #{encryption_key => EncryptionKey, encrypted_path_secret => Secrets}, Rest}
    else
        _ -> {error, malformed}
    end.

read_group_secrets(Bin0) ->
    maybe
        {ok, Joiner, Bin1} ?= vec(Bin0),
        {ok, Path, Bin2} ?= optional(fun vec/1, Bin1),
        {ok, Psks, Rest} ?= many(fun read_psk_id/1, Bin2),
        {ok, #{joiner_secret => Joiner, path_secret => Path, psks => Psks}, Rest}
    else
        _ -> {error, malformed}
    end.

read_ratchet_tree(Bin) -> many(fun optional_node/1, Bin).

optional_node(Bin) -> optional(fun tree_node/1, Bin).

tree_node(<<1, Bin/binary>>) -> tagged(leaf, read_leaf_node(Bin));
tree_node(<<2, Bin/binary>>) -> tagged(parent, parent_node(Bin));
tree_node(_) -> {error, malformed}.

parent_node(Bin0) ->
    maybe
        {ok, EncryptionKey, Bin1} ?= vec(Bin0),
        {ok, ParentHash, Bin2} ?= vec(Bin1),
        {ok, Unmerged, Rest} ?= numbers(32, Bin2),
        true ?= Unmerged =:= lists:usort(Unmerged),
        {ok,
            #{
                encryption_key => EncryptionKey,
                parent_hash => ParentHash,
                unmerged_leaves => Unmerged
            },
            Rest}
    else
        _ -> {error, malformed}
    end.

-spec tagged(Tag, result(T)) -> result({Tag, T}).
tagged(Tag, {ok, Value, Rest}) -> {ok, {Tag, Value}, Rest};
tagged(_, {error, malformed}) -> {error, malformed}.

-spec vec(binary()) -> result(binary()).
vec(Bin) -> fuin_codec:decode_vec(Bin).

-spec optional(fun((binary()) -> result(T)), binary()) -> result(T | undefined).
optional(_, <<0, Rest/binary>>) -> {ok, undefined, Rest};
optional(Item, <<1, Bin/binary>>) -> Item(Bin);
optional(_, _) -> {error, malformed}.

-spec numbers(16 | 32, binary()) -> result([non_neg_integer()]).
numbers(Bits, Bin) ->
    maybe
        {ok, Body, Rest} ?= vec(Bin),
        0 ?= bit_size(Body) rem Bits,
        {ok, [N || <<N:Bits>> <= Body], Rest}
    else
        _ -> {error, malformed}
    end.

-spec many(fun((binary()) -> result(T)), binary()) -> result([T]).
many(Item, Bin) ->
    maybe
        {ok, Body, Rest} ?= vec(Bin),
        {ok, Items} ?= items(Item, Body, []),
        {ok, Items, Rest}
    else
        _ -> {error, malformed}
    end.

%% Every item today starts with a byte of its own. The guard is for an item
%% added later that could take none, which would make this loop endless.
items(_, <<>>, Items) ->
    {ok, lists:reverse(Items)};
items(Item, Bin, Items) ->
    case Item(Bin) of
        {ok, Value, Rest} when byte_size(Rest) < byte_size(Bin) ->
            items(Item, Rest, [Value | Items]);
        _ ->
            {error, malformed}
    end.
