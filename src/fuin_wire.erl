-module(fuin_wire).
-moduledoc """
The terms that the wire structs of RFC 9420 are read into.

`fuin_decode` reads them from bytes and `fuin_encode` writes them back. This
module holds only the types.

The rules:

- A struct is a map with the field names of the RFC.
- A struct of one field is that field: a certificate and a path secret are
  binaries. A fixed pair or triple is a tuple: an extension, an HPKE
  ciphertext, the lifetime inside a leaf source.
- A `select` is a tagged tuple, or a bare atom where the case carries nothing.
- A number that picks a `select` case is an atom, and one this library does
  not know is malformed, since the length of what follows is unknown:
  proposal type, credential type, wire format, sender type.
- A number that is only carried stays a number: cipher suite, extension type,
  the version of a key package, the lists in the capabilities.
- An `optional` that is absent is `undefined`.
""".

-export_type([
    u16/0,
    u32/0,
    u64/0,
    extension/0,
    credential/0,
    capabilities/0,
    leaf_source/0,
    leaf_node/0,
    key_package/0,
    psk_id/0,
    usage/0,
    reinit/0,
    proposal/0,
    proposal_or_ref/0,
    hpke_ciphertext/0,
    path_node/0,
    update_path/0,
    commit/0,
    sender/0,
    content_type/0,
    content/0,
    framed_content/0,
    auth/0,
    wire_format/0,
    authenticated_content/0,
    sender_data/0,
    public_message/0,
    private_message/0,
    group_context/0,
    group_info/0,
    encrypted_secrets/0,
    welcome/0,
    group_secrets/0,
    parent_node/0,
    tree_node/0,
    ratchet_tree/0,
    required/0,
    external_sender/0,
    message/0
]).

-doc "An unsigned 16-bit integer, `uint16` on the wire.".
-type u16() :: 0..16#FFFF.
-doc "An unsigned 32-bit integer, `uint32` on the wire.".
-type u32() :: 0..16#FFFFFFFF.
-doc "An unsigned 64-bit integer, `uint64` on the wire.".
-type u64() :: 0..16#FFFFFFFFFFFFFFFF.

-doc """
An Extension: its type and its encoded data. The data of a type this library
does not know is carried as it is.
""".
-type extension() :: {Type :: u16(), Data :: binary()}.

-doc """
A Credential, section 5.3: a basic one holds an identity, an X.509 one a chain
of DER certificates. This library opens neither.
""".
-type credential() :: {basic, Identity :: binary()} | {x509, Certificates :: [binary()]}.

-doc """
The Capabilities of a leaf node: the versions, cipher suites, extension types,
proposal types and credential types its client supports.
""".
-type capabilities() :: #{
    versions := [u16()],
    cipher_suites := [u16()],
    extensions := [u16()],
    proposals := [u16()],
    credentials := [u16()]
}.

-doc """
Where a leaf node came from: a key package with its lifetime in seconds since
1970, an Update proposal, or a commit with the parent hash of its path.
""".
-type leaf_source() ::
    {key_package, NotBefore :: u64(), NotAfter :: u64()}
    | update
    | {commit, ParentHash :: binary()}.

-doc """
A LeafNode, section 7.2: a member's keys, credential and capabilities, signed
with its signature key.
""".
-type leaf_node() :: #{
    encryption_key := binary(),
    signature_key := binary(),
    credential := credential(),
    capabilities := capabilities(),
    source := leaf_source(),
    extensions := [extension()],
    signature := binary()
}.

-doc "A KeyPackage, section 10: what a client publishes so that others can add it to a group.".
-type key_package() :: #{
    version := u16(),
    cipher_suite := u16(),
    init_key := binary(),
    leaf_node := leaf_node(),
    extensions := [extension()],
    signature := binary()
}.

-doc "What a resumption PSK is for: `application`, `reinit` or `branch`.".
-type usage() :: application | reinit | branch.

-doc """
A PreSharedKeyID, section 8.4: an external PSK by its id, or a resumption PSK
by group and epoch. Each carries a fresh nonce.
""".
-type psk_id() ::
    {external, Id :: binary(), Nonce :: binary()}
    | {resumption, usage(), GroupId :: binary(), Epoch :: u64(), Nonce :: binary()}.

-doc "The body of a ReInit proposal: the group, version, suite and extensions to start again with.".
-type reinit() :: #{
    group_id := binary(),
    version := u16(),
    cipher_suite := u16(),
    extensions := [extension()]
}.

-doc "A Proposal, section 12.1. `remove` names the leaf index of the member to remove.".
-type proposal() ::
    {add, key_package()}
    | {update, leaf_node()}
    | {remove, Leaf :: u32()}
    | {psk, psk_id()}
    | {reinit, reinit()}
    | {external_init, KemOutput :: binary()}
    | {group_context_extensions, [extension()]}.

-doc """
An entry in the proposal list of a Commit: a proposal in full, or the
reference of one sent before.
""".
-type proposal_or_ref() :: {proposal, proposal()} | {reference, binary()}.

-doc "An HPKECiphertext: the KEM output and the ciphertext.".
-type hpke_ciphertext() :: {KemOutput :: binary(), Ciphertext :: binary()}.

-doc """
An UpdatePathNode: the new public key of a node on the path, and its path
secret encrypted to each node in the resolution of its copath node.
""".
-type path_node() :: #{
    encryption_key := binary(),
    encrypted_path_secret := [hpke_ciphertext()]
}.

-doc """
An UpdatePath: the committer's new leaf node and one entry for each parent on
its filtered direct path.
""".
-type update_path() :: #{leaf_node := leaf_node(), nodes := [path_node()]}.

-doc "A Commit: the proposals it applies, and its update path or `undefined`.".
-type commit() :: #{proposals := [proposal_or_ref()], path := update_path() | undefined}.

-doc """
The Sender of content, section 6: a member by leaf index, an external sender
by its index in the group's `external_senders`, or a new member that proposes
its own Add or commits its own way in.
""".
-type sender() ::
    {member, Leaf :: u32()}
    | {external, Index :: u32()}
    | new_member_proposal
    | new_member_commit.

-doc "Which of application data, a proposal or a commit some content is.".
-type content_type() :: application | proposal | commit.

-doc "The body of FramedContent, by its content type.".
-type content() :: {application, binary()} | {proposal, proposal()} | {commit, commit()}.

-doc """
FramedContent, section 6: content with the group, epoch and sender it is for,
and the authenticated data that travels in the clear with it.
""".
-type framed_content() :: #{
    group_id := binary(),
    epoch := u64(),
    sender := sender(),
    authenticated_data := binary(),
    content := content()
}.

-doc "The confirmation tag is there for a commit and `undefined` otherwise.".
-type auth() :: #{signature := binary(), confirmation_tag := binary() | undefined}.

-doc "The wire format a piece of content is signed for.".
-type wire_format() :: public_message | private_message.

-doc "Content with its signature, whichever way it travelled.".
-type authenticated_content() :: #{
    wire_format := wire_format(),
    content := framed_content(),
    auth := auth()
}.

-doc "Who sent a PrivateMessage, and with which key of their ratchet.".
-type sender_data() :: #{leaf := u32(), generation := u32(), reuse_guard := <<_:32>>}.

-doc "The membership tag is there for a member sender and `undefined` otherwise.".
-type public_message() :: #{
    content := framed_content(),
    auth := auth(),
    membership_tag := binary() | undefined
}.

-doc """
A PrivateMessage, section 6: the sender and the content are encrypted, the
group, epoch, content type and authenticated data are not.
""".
-type private_message() :: #{
    group_id := binary(),
    epoch := u64(),
    content_type := content_type(),
    authenticated_data := binary(),
    encrypted_sender_data := binary(),
    ciphertext := binary()
}.

-doc """
The GroupContext: the state of a group that every member of one epoch agrees
on and that the key schedule and signatures cover.
""".
-type group_context() :: #{
    version := u16(),
    cipher_suite := u16(),
    group_id := binary(),
    epoch := u64(),
    tree_hash := binary(),
    confirmed_transcript_hash := binary(),
    extensions := [extension()]
}.

-doc """
A GroupInfo: the group context and extensions of an epoch with its
confirmation tag, signed by the member at leaf `signer`. A joiner reads it
from a Welcome, an external joiner from a member.
""".
-type group_info() :: #{
    group_context := group_context(),
    extensions := [extension()],
    confirmation_tag := binary(),
    signer := u32(),
    signature := binary()
}.

-doc """
One EncryptedGroupSecrets of a Welcome: the reference of the key package of
the new member it is for, and the group secrets encrypted to that key package.
""".
-type encrypted_secrets() :: #{
    new_member := binary(),
    encrypted_group_secrets := hpke_ciphertext()
}.

-doc """
A Welcome, section 12.4.3.1: the group secrets encrypted to each new member,
and the GroupInfo encrypted under a key from the welcome secret.
""".
-type welcome() :: #{
    cipher_suite := u16(),
    secrets := [encrypted_secrets()],
    encrypted_group_info := binary()
}.

-doc "A secret. See ADR 0002.".
-type group_secrets() :: #{
    joiner_secret := binary(),
    path_secret := binary() | undefined,
    psks := [psk_id()]
}.

-doc """
A ParentNode of the ratchet tree: its public key, the parent hash that ties it
to the node below, and the leaves added since its key was set.
""".
-type parent_node() :: #{
    encryption_key := binary(),
    parent_hash := binary(),
    unmerged_leaves := [u32()]
}.

-doc """
One entry of an `external_senders` extension, section 12.1.8.1: someone who is
not a member and may still send proposals to the group.
""".
-type external_sender() :: #{signature_key := binary(), credential := credential()}.

-doc "The body of a `required_capabilities` extension, section 11.1.".
-type required() :: #{extensions := [u16()], proposals := [u16()], credentials := [u16()]}.

-doc "A non-blank node of the ratchet tree.".
-type tree_node() :: {leaf, leaf_node()} | {parent, parent_node()}.

-doc "The nodes in array order. A blank node is `undefined`.".
-type ratchet_tree() :: [tree_node() | undefined].

-doc "An MLSMessage without its version: the wire format and what it carries.".
-type message() ::
    {public_message, public_message()}
    | {private_message, private_message()}
    | {welcome, welcome()}
    | {group_info, group_info()}
    | {key_package, key_package()}.
