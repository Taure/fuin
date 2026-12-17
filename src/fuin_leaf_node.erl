-module(fuin_leaf_node).
-moduledoc """
The signature of a leaf node, RFC 9420 section 7.2.

A leaf made by an update or a commit is signed together with its group id and
its leaf index, so it cannot be moved to another group or another place in the
tree. A leaf in a key package is signed on its own.
""".

-export([sign/4, verify/3]).

-export_type([binding/0]).

-doc "The group and the leaf index a leaf is signed for, or `none` for a leaf in a key package.".
-type binding() :: {GroupId :: binary(), Leaf :: fuin_wire:u32()} | none.

-doc "Sets the signature. The one the leaf came with is ignored.".
-spec sign(fuin_suite:t(), binary(), fuin_wire:leaf_node(), binding()) -> fuin_wire:leaf_node().
sign(Suite, SignatureKey, Leaf, Binding) ->
    Leaf#{
        signature := fuin_crypto:sign_with_label(
            Suite, SignatureKey, ~"LeafNodeTBS", fuin_encode:leaf_node_tbs(Leaf, Binding)
        )
    }.

-doc """
A leaf from an update or a commit is never valid without a group and a leaf
index to check it against.
""".
-spec verify(fuin_suite:t(), fuin_wire:leaf_node(), binding()) -> boolean().
verify(_, #{source := update}, none) ->
    false;
verify(_, #{source := {commit, _}}, none) ->
    false;
verify(Suite, #{signature_key := PublicKey, signature := Signature} = Leaf, Binding) ->
    fuin_crypto:verify_with_label(
        Suite, PublicKey, ~"LeafNodeTBS", fuin_encode:leaf_node_tbs(Leaf, Binding), Signature
    ).
