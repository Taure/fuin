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

-type u16() :: 0..16#FFFF.
-type u32() :: 0..16#FFFFFFFF.
-type u64() :: 0..16#FFFFFFFFFFFFFFFF.

-type extension() :: {Type :: u16(), Data :: binary()}.

-type credential() :: {basic, Identity :: binary()} | {x509, Certificates :: [binary()]}.

-type capabilities() :: #{
    versions := [u16()],
    cipher_suites := [u16()],
    extensions := [u16()],
    proposals := [u16()],
    credentials := [u16()]
}.

-type leaf_source() ::
    {key_package, NotBefore :: u64(), NotAfter :: u64()}
    | update
    | {commit, ParentHash :: binary()}.

-type leaf_node() :: #{
    encryption_key := binary(),
    signature_key := binary(),
    credential := credential(),
    capabilities := capabilities(),
    source := leaf_source(),
    extensions := [extension()],
    signature := binary()
}.

-type key_package() :: #{
    version := u16(),
    cipher_suite := u16(),
    init_key := binary(),
    leaf_node := leaf_node(),
    extensions := [extension()],
    signature := binary()
}.

-type usage() :: application | reinit | branch.

-type psk_id() ::
    {external, Id :: binary(), Nonce :: binary()}
    | {resumption, usage(), GroupId :: binary(), Epoch :: u64(), Nonce :: binary()}.

-type reinit() :: #{
    group_id := binary(),
    version := u16(),
    cipher_suite := u16(),
    extensions := [extension()]
}.

-type proposal() ::
    {add, key_package()}
    | {update, leaf_node()}
    | {remove, Leaf :: u32()}
    | {psk, psk_id()}
    | {reinit, reinit()}
    | {external_init, KemOutput :: binary()}
    | {group_context_extensions, [extension()]}.

-type proposal_or_ref() :: {proposal, proposal()} | {reference, binary()}.

-type hpke_ciphertext() :: {KemOutput :: binary(), Ciphertext :: binary()}.

-type path_node() :: #{
    encryption_key := binary(),
    encrypted_path_secret := [hpke_ciphertext()]
}.

-type update_path() :: #{leaf_node := leaf_node(), nodes := [path_node()]}.

-type commit() :: #{proposals := [proposal_or_ref()], path := update_path() | undefined}.

-type sender() ::
    {member, Leaf :: u32()}
    | {external, Index :: u32()}
    | new_member_proposal
    | new_member_commit.

-type content_type() :: application | proposal | commit.

-type content() :: {application, binary()} | {proposal, proposal()} | {commit, commit()}.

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

-type private_message() :: #{
    group_id := binary(),
    epoch := u64(),
    content_type := content_type(),
    authenticated_data := binary(),
    encrypted_sender_data := binary(),
    ciphertext := binary()
}.

-type group_context() :: #{
    version := u16(),
    cipher_suite := u16(),
    group_id := binary(),
    epoch := u64(),
    tree_hash := binary(),
    confirmed_transcript_hash := binary(),
    extensions := [extension()]
}.

-type group_info() :: #{
    group_context := group_context(),
    extensions := [extension()],
    confirmation_tag := binary(),
    signer := u32(),
    signature := binary()
}.

-type encrypted_secrets() :: #{
    new_member := binary(),
    encrypted_group_secrets := hpke_ciphertext()
}.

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

-type tree_node() :: {leaf, leaf_node()} | {parent, parent_node()}.

-doc "The nodes in array order. A blank node is `undefined`.".
-type ratchet_tree() :: [tree_node() | undefined].

-type message() ::
    {public_message, public_message()}
    | {private_message, private_message()}
    | {welcome, welcome()}
    | {group_info, group_info()}
    | {key_package, key_package()}.
