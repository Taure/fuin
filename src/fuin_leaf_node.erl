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

-export([sign/4, verify/3, suits/4, kind/1, typed/1, census/1, added/2, removed/2, no_rules/0]).

-export_type([binding/0, place/0, rules/0, census/0]).

-define(CHAIN, 16).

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
credential of a type the leaf itself lists, and for X.509 one to 16
certificates and none of them empty, support for what the group requires, no
extension it does not claim to know, the source that fits where it was found,
a lifetime that holds, a signature key in the encoding of the suite, and an
encryption key that can be encrypted to. The lifetime is that of a key
package and is held against the time only where a key package is taken: a
member's leaf stays in the tree long after.

It does not check the signature, see `verify/3`, nor that its keys are new to
the tree. Nor does it ask that the capabilities list the suite of the group:
section 7.3 does not, and key packages in use leave it out.
""".
-spec suits(fuin_suite:t(), fuin_wire:leaf_node(), place(), rules()) ->
    ok
    | {error,
        credential
        | capabilities
        | extensions
        | source
        | lifetime
        | signature_key
        | invalid_key}.
suits(Suite, Leaf, Place, #{required := Required, now := Now}) ->
    #{
        encryption_key := Key,
        signature_key := SignatureKey,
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
        ok ?= check(fuin_suite:encoded(Suite, SignatureKey), signature_key),
        check(fuin_hpke:valid(Suite, Key), invalid_key)
    end.

check(true, _) -> ok;
check(false, Reason) -> {error, Reason}.

-doc """
What kind of credential a leaf may hold, or `none`: a chain of no certificate,
of more than 16, or with an empty one in it.
""".
-spec kind(fuin_wire:credential()) -> basic | x509 | none.
kind({basic, _}) ->
    basic;
kind({x509, [_ | _] = Chain}) when length(Chain) =< ?CHAIN ->
    case lists:member(<<>>, Chain) of
        false -> x509;
        true -> none
    end;
kind({x509, _}) ->
    none.

%% The type on the wire, section 17.5.
type(Credential) ->
    case kind(Credential) of
        basic -> 1;
        x509 -> 2;
        none -> none
    end.

-doc """
Section 7.3, for the members of a tree together: every member lists the
credential type of every member, so each can judge all the others.
""".
-spec typed([fuin_wire:leaf_node()]) -> ok | {error, credential}.
typed(Leaves) ->
    held(census(Leaves)).

-doc """
How many leaves there are, how many hold a credential of each type and how
many list each type: enough to hold `typed/1` against leaves that come and go
one at a time, without walking the members for each.
""".
-opaque census() :: #{
    leaves := non_neg_integer(),
    used := #{fuin_wire:u16() | none => pos_integer()},
    listed := #{fuin_wire:u16() => pos_integer()}
}.

-doc "The census of these leaves.".
-spec census([fuin_wire:leaf_node()]) -> census().
census(Leaves) ->
    tallied(Leaves, #{leaves => 0, used => #{}, listed => #{}}).

tallied([], Census) -> Census;
tallied([Leaf | Rest], Census) -> tallied(Rest, moved(Census, Leaf, 1)).

-doc "The census with one more leaf, if `typed/1` then holds for all of them.".
-spec added(census(), fuin_wire:leaf_node()) -> {ok, census()} | {error, credential}.
added(Census, Leaf) ->
    More = moved(Census, Leaf, 1),
    case held(More) of
        ok -> {ok, More};
        {error, credential} -> {error, credential}
    end.

-doc "The census without a leaf that was counted in it.".
-spec removed(census(), fuin_wire:leaf_node()) -> census().
removed(Census, Leaf) ->
    moved(Census, Leaf, -1).

held(#{leaves := Leaves, used := Used, listed := Listed}) ->
    check([Type || Type := _ <- Used, maps:get(Type, Listed, 0) =/= Leaves] =:= [], credential).

moved(#{leaves := Leaves, used := Used, listed := Listed}, Leaf, By) ->
    #{credential := Credential, capabilities := #{credentials := Types}} = Leaf,
    #{
        leaves => Leaves + By,
        used => bumped([type(Credential)], Used, By),
        listed => bumped(lists:usort(Types), Listed, By)
    }.

bumped([], Counts, _) ->
    Counts;
bumped([Type | Rest], Counts, By) ->
    case maps:get(Type, Counts, 0) + By of
        0 -> bumped(Rest, maps:remove(Type, Counts), By);
        Count -> bumped(Rest, Counts#{Type => Count}, By)
    end.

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
