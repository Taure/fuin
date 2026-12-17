-module(fuin_tree).
-moduledoc """
The ratchet tree, RFC 9420 sections 4 and 7: the public state of a group.

The tree is full: it has a power of two leaves, and blank nodes fill what is
not in use. On the wire the blank nodes after the last one in use are left
out; `from_nodes/1` puts them back and `to_nodes/1` drops them.

Nothing here is secret. The private keys of a member live elsewhere.

A tree that came from someone else must pass `validate/3` before it is
trusted, and its tree hash must match the one the group signed.
""".

-export([
    new/1,
    from_nodes/1,
    to_nodes/1,
    leaves/1,
    member/2,
    members/1,
    resolution/2,
    hash/2,
    hash/3,
    add/2,
    update/3,
    remove/2,
    validate/3
]).

-export_type([t/0]).

-opaque t() :: #{leaves := pos_integer(), nodes := nodes()}.

-type nodes() :: #{fuin_tree_math:index() => fuin_wire:tree_node()}.

-doc "The tree of a group with one member.".
-spec new(fuin_wire:leaf_node()) -> t().
new(Leaf) ->
    #{leaves => 1, nodes => #{0 => {leaf, Leaf}}}.

-doc """
Builds a tree from the nodes of a `ratchet_tree` extension. The list must end
in a node that is in use, and a leaf may only sit at an even place and a
parent at an odd one. This checks the shape and nothing else.
""".
-spec from_nodes(fuin_wire:ratchet_tree()) -> {ok, t()} | {error, invalid_tree}.
from_nodes(List) ->
    Nodes = indexed(0, List),
    Placed = [ok || {Index, {Kind, _}} <- Nodes, Kind =:= kind(Index)],
    case
        List =/= [] andalso lists:last(List) =/= undefined andalso
            length(Placed) =:= length(Nodes)
    of
        true -> {ok, #{leaves => leaves_for(length(List), 1), nodes => maps:from_list(Nodes)}};
        false -> {error, invalid_tree}
    end.

-spec indexed(fuin_tree_math:index(), fuin_wire:ratchet_tree()) ->
    [{fuin_tree_math:index(), fuin_wire:tree_node()}].
indexed(_, []) -> [];
indexed(Index, [undefined | Rest]) -> indexed(Index + 1, Rest);
indexed(Index, [Node | Rest]) -> [{Index, Node} | indexed(Index + 1, Rest)].

kind(Index) when Index rem 2 =:= 0 -> leaf;
kind(_) -> parent.

leaves_for(Count, Leaves) when 2 * Leaves - 1 >= Count -> Leaves;
leaves_for(Count, Leaves) -> leaves_for(Count, 2 * Leaves).

-spec to_nodes(t()) -> fuin_wire:ratchet_tree().
to_nodes(#{nodes := Nodes}) ->
    [maps:get(Index, Nodes, undefined) || Index <- lists:seq(0, last(maps:keys(Nodes), -1))].

-spec last([fuin_tree_math:index()], integer()) -> integer().
last([], Last) -> Last;
last([Index | Rest], Last) when Index > Last -> last(Rest, Index);
last([_ | Rest], Last) -> last(Rest, Last).

-doc "How many leaves the tree has room for, in use or blank.".
-spec leaves(t()) -> pos_integer().
leaves(#{leaves := Leaves}) -> Leaves.

-spec member(t(), integer()) -> {ok, fuin_wire:leaf_node()} | {error, no_member}.
member(#{nodes := Nodes}, Leaf) ->
    case Nodes of
        #{2 * Leaf := {leaf, Node}} -> {ok, Node};
        #{} -> {error, no_member}
    end.

-spec members(t()) -> [{Leaf :: fuin_wire:u32(), fuin_wire:leaf_node()}].
members(#{leaves := Leaves, nodes := Nodes}) ->
    [
        {Leaf, Node}
     || Leaf <- lists:seq(0, Leaves - 1), {leaf, Node} <- [maps:get(2 * Leaf, Nodes, undefined)]
    ].

-doc """
The nodes that stand in for a node when something is encrypted to it, section
4.1.1: the node itself and its unmerged leaves if it is in use, and otherwise
whatever stands in for its children.
""".
-spec resolution(t(), fuin_tree_math:index()) -> [fuin_tree_math:index()].
resolution(#{leaves := Leaves} = Tree, Index) ->
    true = fuin_tree_math:in_tree(Index, Leaves),
    resolve(Tree, Index).

resolve(#{nodes := Nodes} = Tree, Index) ->
    case Nodes of
        #{Index := {leaf, _}} ->
            [Index];
        #{Index := {parent, #{unmerged_leaves := Unmerged}}} ->
            [Index | [2 * Leaf || Leaf <- Unmerged]];
        #{} ->
            case fuin_tree_math:level(Index) of
                0 ->
                    [];
                _ ->
                    resolve(Tree, fuin_tree_math:left(Index)) ++
                        resolve(Tree, fuin_tree_math:right(Index))
            end
    end.

-doc "The tree hash of the whole tree, section 7.8.".
-spec hash(fuin_suite:t(), t()) -> binary().
hash(Suite, #{leaves := Leaves} = Tree) ->
    hash(Suite, Tree, fuin_tree_math:root(Leaves)).

-doc "The tree hash of the subtree under one node.".
-spec hash(fuin_suite:t(), t(), fuin_tree_math:index()) -> binary().
hash(Suite, #{leaves := Leaves} = Tree, Index) ->
    true = fuin_tree_math:in_tree(Index, Leaves),
    hash(Suite, Tree, Index, #{}).

%% `Without` holds the leaves to treat as blank and as never having been
%% unmerged. That is the tree a parent hash was computed over.
hash(Suite, #{nodes := Nodes} = Tree, Index, Without) ->
    case fuin_tree_math:level(Index) of
        0 ->
            Leaf = Index div 2,
            Node =
                case Nodes of
                    #{Index := {leaf, Found}} when not is_map_key(Leaf, Without) -> Found;
                    #{} -> undefined
                end,
            fuin_suite:hash(Suite, fuin_encode:leaf_hash_input(Leaf, Node));
        _ ->
            Left = hash(Suite, Tree, fuin_tree_math:left(Index), Without),
            Right = hash(Suite, Tree, fuin_tree_math:right(Index), Without),
            Node =
                case Nodes of
                    #{Index := {parent, #{unmerged_leaves := Unmerged} = Parent}} ->
                        Parent#{
                            unmerged_leaves := [L || L <- Unmerged, not is_map_key(L, Without)]
                        };
                    #{} ->
                        undefined
                end,
            fuin_suite:hash(Suite, fuin_encode:node_hash_input(Node, Left, Right))
    end.

-doc """
Puts a new member in the leftmost blank leaf, or in a new leaf if there is
none, section 12.1.1. The parents above it list it as unmerged: they hold keys
it was never sent.
""".
-spec add(t(), fuin_wire:leaf_node()) -> {Leaf :: fuin_wire:u32(), t()}.
add(#{leaves := Leaves, nodes := Nodes}, Node) ->
    {Leaf, Grown} = free(Leaves, Nodes),
    Above = fuin_tree_math:direct_path(2 * Leaf, Grown),
    {Leaf, #{leaves => Grown, nodes => unmerge(Above, Leaf, Nodes#{2 * Leaf => {leaf, Node}})}}.

-spec unmerge([fuin_tree_math:index()], fuin_wire:u32(), nodes()) -> nodes().
unmerge([], _, Nodes) ->
    Nodes;
unmerge([Index | Rest], Leaf, Nodes) ->
    case Nodes of
        #{Index := {parent, #{unmerged_leaves := Listed} = Parent}} ->
            Unmerged = {parent, Parent#{unmerged_leaves := insert(Leaf, Listed)}},
            unmerge(Rest, Leaf, Nodes#{Index := Unmerged});
        #{} ->
            unmerge(Rest, Leaf, Nodes)
    end.

-spec insert(fuin_wire:u32(), [fuin_wire:u32()]) -> [fuin_wire:u32()].
insert(Leaf, [Next | Rest]) when Next < Leaf -> [Next | insert(Leaf, Rest)];
insert(Leaf, [Leaf | _] = Listed) -> Listed;
insert(Leaf, Listed) -> [Leaf | Listed].

-spec free(pos_integer(), nodes()) -> {fuin_wire:u32(), pos_integer()}.
free(Leaves, Nodes) ->
    case [Leaf || Leaf <- lists:seq(0, Leaves - 1), not is_map_key(2 * Leaf, Nodes)] of
        [Leaf | _] -> {Leaf, Leaves};
        [] -> {Leaves, 2 * Leaves}
    end.

-doc """
Replaces a member's leaf and blanks the parents above it, section 12.1.2.
Fails for a leaf that is not a member.
""".
-spec update(t(), fuin_wire:u32(), fuin_wire:leaf_node()) -> t().
update(#{leaves := Leaves, nodes := Nodes} = Tree, Leaf, Node) when is_map_key(2 * Leaf, Nodes) ->
    Blanked = blank(Leaves, Nodes, Leaf),
    Tree#{nodes := Blanked#{2 * Leaf => {leaf, Node}}}.

-doc """
Blanks a member's leaf and the parents above it, then cuts the tree in half
for as long as its right half has no member, section 12.1.3. Fails for a leaf
that is not a member.
""".
-spec remove(t(), fuin_wire:u32()) -> t().
remove(#{leaves := Leaves, nodes := Nodes} = Tree, Leaf) when is_map_key(2 * Leaf, Nodes) ->
    truncate(Tree#{nodes := blank(Leaves, Nodes, Leaf)}).

blank(Leaves, Nodes, Leaf) ->
    maps:without([2 * Leaf | fuin_tree_math:direct_path(2 * Leaf, Leaves)], Nodes).

truncate(#{leaves := Leaves, nodes := Nodes} = Tree) when Leaves > 1 ->
    case [Index || Index := {leaf, _} <- Nodes, Index >= Leaves] of
        [] ->
            truncate(#{
                leaves => Leaves div 2,
                nodes => #{Index => Node || Index := Node <- Nodes, Index < Leaves - 1}
            });
        [_ | _] ->
            Tree
    end;
truncate(Tree) ->
    Tree.

-doc """
Checks a tree that came from someone else, as section 12.4.3.1 asks of a
member who joins:

- every leaf in use is signed by its own signature key, for this group and
  this place in the tree;
- no two members share a signature key, and no two nodes share an encryption
  key;
- the unmerged leaves of a parent are in increasing order, each is a member
  below it, and each is also listed by every parent in use between the two;
- every parent in use is covered by a parent hash that a member signed.

It does not check that a member's credential or capabilities suit the group.
""".
-spec validate(fuin_suite:t(), t(), binary()) ->
    ok | {error, signature | duplicate_key | unmerged_leaves | parent_hash}.
validate(Suite, Tree, GroupId) ->
    maybe
        ok ?= signed(Suite, Tree, GroupId),
        ok ?= distinct(Tree),
        ok ?= listed(Tree),
        chained(Suite, Tree)
    end.

signed(Suite, Tree, GroupId) ->
    Bad = [
        Leaf
     || {Leaf, Node} <- members(Tree), not fuin_leaf_node:verify(Suite, Node, {GroupId, Leaf})
    ],
    passed(Bad, signature).

distinct(#{nodes := Nodes} = Tree) ->
    Signature = [Key || {_, #{signature_key := Key}} <- members(Tree)],
    Encryption = [Key || _ := {_, #{encryption_key := Key}} <- Nodes],
    case repeated(Signature) orelse repeated(Encryption) of
        true -> {error, duplicate_key};
        false -> ok
    end.

repeated(Keys) -> length(lists:usort(Keys)) =/= length(Keys).

listed(#{leaves := Leaves, nodes := Nodes}) ->
    Bad = [
        Index
     || Index := {parent, #{unmerged_leaves := Listed}} <- Nodes,
        not increasing(Listed) orelse
            [] =/= [Leaf || Leaf <- Listed, not listed(Leaves, Nodes, Index, Leaf)]
    ],
    passed(Bad, unmerged_leaves).

increasing([First | [Second | _] = Rest]) -> First < Second andalso increasing(Rest);
increasing(_) -> true.

%% A leaf belongs in the list of a parent when it is a member below that
%% parent and every parent in use between the two lists it too.
listed(Leaves, Nodes, Parent, Leaf) ->
    below(2 * Leaf, Parent) andalso is_map_key(2 * Leaf, Nodes) andalso
        [] =:=
            [
                Between
             || Between <- fuin_tree_math:direct_path(2 * Leaf, Leaves),
                below(Between, Parent),
                {parent, #{unmerged_leaves := Listed}} <- [maps:get(Between, Nodes, undefined)],
                not lists:member(Leaf, Listed)
            ].

below(Index, Above) ->
    Span = (1 bsl fuin_tree_math:level(Above)) - 1,
    Index >= Above - Span andalso Index =< Above + Span.

chained(Suite, #{nodes := Nodes} = Tree) ->
    Bad = [Index || Index := {parent, _} <- Nodes, not covered(Suite, Tree, Index)],
    passed(Bad, parent_hash).

passed([], _) -> ok;
passed([_ | _], Reason) -> {error, Reason}.

%% Section 7.9.2. A parent is covered when a node below it, on one side,
%% carries the parent hash of this parent taken over the other side, and that
%% node is all that stands in for its side apart from the leaves added since.
covered(Suite, Tree, Parent) ->
    Left = fuin_tree_math:left(Parent),
    Right = fuin_tree_math:right(Parent),
    linked(Suite, Tree, Parent, Left, Right) orelse linked(Suite, Tree, Parent, Right, Left).

linked(Suite, #{nodes := Nodes} = Tree, Parent, Child, Sibling) ->
    #{Parent := {parent, #{unmerged_leaves := Unmerged} = Node}} = Nodes,
    Resolution = resolve(Tree, Child),
    Since = [2 * Leaf || Leaf <- Unmerged, below(2 * Leaf, Child)],
    case Resolution -- Since of
        [Index] ->
            lists:sort(Resolution) =:= lists:sort([Index | Since]) andalso
                same(carried(maps:get(Index, Nodes)), parent_hash(Suite, Tree, Node, Sibling));
        _ ->
            false
    end.

parent_hash(Suite, Tree, Node, Sibling) ->
    #{encryption_key := Key, parent_hash := Above, unmerged_leaves := Unmerged} = Node,
    Original = hash(Suite, Tree, Sibling, maps:from_keys(Unmerged, true)),
    fuin_suite:hash(Suite, fuin_encode:parent_hash_input(Key, Above, Original)).

carried({parent, #{parent_hash := Hash}}) -> Hash;
carried({leaf, #{source := {commit, Hash}}}) -> Hash;
carried({leaf, _}) -> none.

same(none, _) ->
    false;
same(Hash, Expected) ->
    byte_size(Hash) =:= byte_size(Expected) andalso crypto:hash_equals(Hash, Expected).
