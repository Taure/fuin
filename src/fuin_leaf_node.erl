-module(fuin_leaf_node).
-moduledoc """
The leaf node of a member, RFC 9420 sections 7.2 and 7.3: its signature, and
whether it may be in a group.

A leaf made by an update or a commit is signed together with its group id and
its leaf index, so it cannot be moved to another group or another place in the
tree. A leaf in a key package is signed on its own.

A credential is basic or X.509. Whether the identity in one is who it says it
is, the library cannot know: that is for whoever uses it to decide. A
certificate is carried and never opened, so that its key is the signature key
of the leaf, section 5.3, is for the caller to check too.
""".

-export([sign/4, verify/3, suits/4, typed/1, no_rules/0]).

-export_type([binding/0, place/0, rules/0]).

-doc "Where a leaf was found. A leaf in a tree may be of any source.".
-type place() :: key_package | update | commit | tree.

-doc """
What a group asks of a leaf: its required capabilities, and the time in
seconds since 1970 to hold lifetimes against, or `undefined` to leave them
unchecked.
""".
-type rules() :: #{required := fuin_wire:required(), now := fuin_wire:u64() | undefined}.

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

-doc "The rules of a group that requires nothing and checks no lifetime.".
-spec no_rules() -> rules().
no_rules() ->
    #{required => #{extensions => [], proposals => [], credentials => []}, now => undefined}.

-doc """
Section 7.3, as far as a leaf can be judged without the tree it goes in: a
credential of a type the leaf itself lists, and for X.509 at least one
certificate, support for what the group requires, no extension it does
not claim to know, the source that fits where it was found, a lifetime that
holds, and an encryption key that can be encrypted to. The lifetime is that of
a key package and is held against the time only where a key package is taken:
a member's leaf stays in the tree long after.

It does not check the signature, see `verify/3`, nor that its keys are new to
the tree. Nor does it ask that the capabilities list the suite of the group:
section 7.3 does not, and key packages in use leave it out.
""".
-spec suits(fuin_suite:t(), fuin_wire:leaf_node(), place(), rules()) ->
    ok | {error, credential | capabilities | extensions | source | lifetime | invalid_key}.
suits(Suite, Leaf, Place, #{required := Required, now := Now}) ->
    #{
        encryption_key := Key,
        credential := Credential,
        capabilities := Capabilities,
        source := Source,
        extensions := Extensions
    } = Leaf,
    #{credentials := Credentials} = Capabilities,
    maybe
        ok ?= check(lists:member(type(Credential), Credentials), credential),
        ok ?= check(capable(Capabilities, Required), capabilities),
        ok ?= check(capable(Capabilities, claimed(Extensions)), extensions),
        ok ?= check(placed(Source, Place), source),
        ok ?= check(Place =/= key_package orelse alive(Source, Now), lifetime),
        check(fuin_hpke:valid(Suite, Key), invalid_key)
    end.

check(true, _) -> ok;
check(false, Reason) -> {error, Reason}.

%% The type on the wire, section 17.5, or none for a chain that holds no
%% certificate.
type({basic, _}) -> 1;
type({x509, [_ | _] = Chain}) -> present(lists:member(<<>>, Chain));
type({x509, []}) -> none.

present(false) -> 2;
present(true) -> none.

-doc """
Section 7.3, for the members of a tree together: every member lists the
credential type of every member, so each can judge all the others.
""".
-spec typed([fuin_wire:leaf_node()]) -> ok | {error, credential}.
typed(Leaves) ->
    Used = lists:usort([type(Credential) || #{credential := Credential} <- Leaves]),
    Unable = [
        Listed
     || #{capabilities := #{credentials := Listed}} <- Leaves, Used -- Listed =/= []
    ],
    check(Unable =:= [], credential).

claimed(Extensions) ->
    #{extensions => [Type || {Type, _} <- Extensions], proposals => [], credentials => []}.

%% The types this document defines are known to everyone and are not listed,
%% section 7.2.
capable(Capabilities, Required) ->
    #{extensions := Extensions, proposals := Proposals, credentials := Credentials} = Capabilities,
    #{extensions := NeedExtensions, proposals := NeedProposals, credentials := NeedCredentials} =
        Required,
    [Type || Type <- NeedExtensions, Type < 1 orelse Type > 5] -- Extensions =:= [] andalso
        [Type || Type <- NeedProposals, Type < 1 orelse Type > 7] -- Proposals =:= [] andalso
        NeedCredentials -- Credentials =:= [].

placed(_, tree) -> true;
placed({key_package, _, _}, key_package) -> true;
placed(update, update) -> true;
placed({commit, _}, commit) -> true;
placed(_, _) -> false.

alive({key_package, NotBefore, NotAfter}, Now) when is_integer(Now) ->
    NotBefore =< Now andalso Now =< NotAfter;
alive(_, _) ->
    true.
