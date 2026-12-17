-module(fuin_leaf_node).
-moduledoc """
The signature of a leaf node, RFC 9420 section 7.2.

A leaf made by an update or a commit is signed together with its group id and
its leaf index, so it cannot be moved to another group or another place in the
tree. A leaf in a key package is signed on its own.
""".

-export([sign/4, verify/3]).

-export_type([member/0]).

-type member() :: {GroupId :: binary(), Leaf :: fuin_wire:u32()} | none.

-doc "Sets the signature. The one the leaf came with is ignored.".
-spec sign(fuin_suite:t(), binary(), fuin_wire:leaf_node(), member()) -> fuin_wire:leaf_node().
sign(Suite, SignatureKey, Leaf, Member) ->
    Leaf#{
        signature := fuin_crypto:sign_with_label(
            Suite, SignatureKey, ~"LeafNodeTBS", fuin_encode:leaf_node_tbs(Leaf, Member)
        )
    }.

-spec verify(fuin_suite:t(), fuin_wire:leaf_node(), member()) -> boolean().
verify(Suite, #{signature_key := PublicKey, signature := Signature} = Leaf, Member) ->
    fuin_crypto:verify_with_label(
        Suite, PublicKey, ~"LeafNodeTBS", fuin_encode:leaf_node_tbs(Leaf, Member), Signature
    ).
