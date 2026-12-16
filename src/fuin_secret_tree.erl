-module(fuin_secret_tree).
-moduledoc """
The secret tree and its per-sender ratchets, RFC 9420 section 9.

The tree hands out one key and nonce per message. A key and nonce are returned
once: the returned tree no longer holds them, nor any secret they were derived
from. That is the deletion schedule of section 9.2, as far as a runtime that
cannot wipe memory can follow it.

A receiver may ask for a generation ahead of the one it expects. The keys it
skips are kept for messages that arrive late, up to the window given to
`new/4`. A caller that fails to decrypt or verify a message keeps the tree it
had before, so a forged message cannot move a ratchet.
""".

-export([new/3, new/4, next/3, take/4]).

-export_type([t/0, type/0]).

-type type() :: handshake | application.
-type ratchet() :: #{
    generation := non_neg_integer(),
    secret := binary(),
    skipped := #{non_neg_integer() => {binary(), binary()}}
}.
-opaque t() :: #{
    suite := fuin_suite:t(),
    leaves := pos_integer(),
    window := non_neg_integer(),
    nodes := #{fuin_tree_math:index() => binary()},
    ratchets := #{{non_neg_integer(), type()} => ratchet()}
}.

-define(WINDOW, 1000).

-spec new(fuin_suite:t(), pos_integer(), binary()) -> t().
new(Suite, Leaves, Encryption) ->
    new(Suite, Leaves, Encryption, ?WINDOW).

-doc """
`Window` is how many skipped keys one ratchet may hold, counting the ones a
single request would add.
""".
-spec new(fuin_suite:t(), pos_integer(), binary(), non_neg_integer()) -> t().
new(Suite, Leaves, Encryption, Window) ->
    #{
        suite => Suite,
        leaves => Leaves,
        window => Window,
        nodes => #{fuin_tree_math:root(Leaves) => Encryption},
        ratchets => #{}
    }.

-doc "The next unused generation of a sender's ratchet, for sending.".
-spec next(t(), non_neg_integer(), type()) ->
    {ok, Generation :: non_neg_integer(), Key :: binary(), Nonce :: binary(), t()}
    | {error, no_leaf}.
next(Tree, Leaf, Type) ->
    maybe
        {ok, #{generation := Generation} = Ratchet, Tree1} ?= ratchet(Tree, Leaf, Type),
        {Key, Nonce, Ratchet1} = step(Tree1, Ratchet),
        {ok, Generation, Key, Nonce, store(Tree1, Leaf, Type, Ratchet1)}
    end.

-doc "The key and nonce of one generation of a sender's ratchet, for receiving.".
-spec take(t(), non_neg_integer(), type(), non_neg_integer()) ->
    {ok, Key :: binary(), Nonce :: binary(), t()} | {error, no_leaf | used | too_far}.
take(Tree, Leaf, Type, Generation) ->
    maybe
        {ok, Ratchet, Tree1} ?= ratchet(Tree, Leaf, Type),
        {ok, Key, Nonce, Ratchet1} ?= seek(Tree1, Ratchet, Generation),
        {ok, Key, Nonce, store(Tree1, Leaf, Type, Ratchet1)}
    end.

seek(_, #{generation := Current, skipped := Skipped} = Ratchet, Generation) when
    Generation < Current
->
    case maps:take(Generation, Skipped) of
        {{Key, Nonce}, Rest} -> {ok, Key, Nonce, Ratchet#{skipped := Rest}};
        error -> {error, used}
    end;
seek(
    #{window := Window} = Tree, #{generation := Current, skipped := Skipped} = Ratchet, Generation
) ->
    case Generation - Current + map_size(Skipped) of
        Kept when Kept =< Window ->
            Ahead = skip(Tree, Ratchet, lists:seq(Current, Generation - 1)),
            {Key, Nonce, Ratchet1} = step(Tree, Ahead),
            {ok, Key, Nonce, Ratchet1};
        _ ->
            {error, too_far}
    end.

skip(_, Ratchet, []) ->
    Ratchet;
skip(Tree, Ratchet, [Generation | Rest]) ->
    {Key, Nonce, #{skipped := Skipped} = Ratchet1} = step(Tree, Ratchet),
    skip(Tree, Ratchet1#{skipped := Skipped#{Generation => {Key, Nonce}}}, Rest).

step(#{suite := Suite}, #{generation := Generation, secret := Secret} = Ratchet) ->
    Key = fuin_crypto:derive_tree_secret(Suite, Secret, ~"key", Generation, fuin_suite:nk(Suite)),
    Nonce = fuin_crypto:derive_tree_secret(
        Suite, Secret, ~"nonce", Generation, fuin_suite:nn(Suite)
    ),
    Next = fuin_crypto:derive_tree_secret(
        Suite, Secret, ~"secret", Generation, fuin_suite:nh(Suite)
    ),
    {Key, Nonce, Ratchet#{generation := Generation + 1, secret := Next}}.

store(#{ratchets := Ratchets} = Tree, Leaf, Type, Ratchet) ->
    Tree#{ratchets := Ratchets#{{Leaf, Type} => Ratchet}}.

ratchet(#{ratchets := Ratchets} = Tree, Leaf, Type) when is_map_key({Leaf, Type}, Ratchets) ->
    {ok, maps:get({Leaf, Type}, Ratchets), Tree};
ratchet(#{leaves := Leaves} = Tree, Leaf, Type) when is_integer(Leaf), Leaf >= 0, Leaf < Leaves ->
    Tree1 = #{ratchets := Ratchets} = open(Tree, Leaf),
    {ok, maps:get({Leaf, Type}, Ratchets), Tree1};
ratchet(_, _, _) ->
    {error, no_leaf}.

open(#{suite := Suite, leaves := Leaves, nodes := Nodes, ratchets := Ratchets} = Tree, Leaf) ->
    Node = 2 * Leaf,
    Path = lists:reverse([Node | fuin_tree_math:direct_path(Node, Leaves)]),
    {Secret, Nodes1} = maps:take(Node, descend(Suite, Path, Nodes)),
    Tree#{
        nodes := Nodes1,
        ratchets := Ratchets#{
            {Leaf, handshake} => root(Suite, Secret, ~"handshake"),
            {Leaf, application} => root(Suite, Secret, ~"application")
        }
    }.

root(Suite, Secret, Label) ->
    #{
        generation => 0,
        secret => fuin_crypto:expand_with_label(
            Suite, Secret, Label, <<>>, fuin_suite:nh(Suite)
        ),
        skipped => #{}
    }.

descend(_, [_], Nodes) ->
    Nodes;
descend(Suite, [Parent | [_ | _] = Below], Nodes) when is_map_key(Parent, Nodes) ->
    {Secret, Rest} = maps:take(Parent, Nodes),
    Size = fuin_suite:nh(Suite),
    descend(Suite, Below, Rest#{
        fuin_tree_math:left(Parent) =>
            fuin_crypto:expand_with_label(Suite, Secret, ~"tree", ~"left", Size),
        fuin_tree_math:right(Parent) =>
            fuin_crypto:expand_with_label(Suite, Secret, ~"tree", ~"right", Size)
    });
descend(Suite, [_ | Below], Nodes) ->
    descend(Suite, Below, Nodes).
