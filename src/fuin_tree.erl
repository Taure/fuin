-module(fuin_tree).
-moduledoc """
The ratchet tree, RFC 9420 sections 4 and 7: the public state of a group.

The tree is full: it has a power of two leaves, and blank nodes fill what is
not in use. On the wire the blank nodes after the last one in use are left
out; `from_nodes/1` puts them back and `to_nodes/1` drops them.

Nothing here is secret. The private keys of a member live elsewhere.

A tree that came from someone else must pass `validate/3` before it is
trusted, and its tree hash must match the one the group signed.

A tree copies every binary it is given, so it does not keep the message a
node arrived in alive. `add/2` grows a tree without limit: whoever applies
proposals decides how large a group may get.
""".

-export([
    new/1,
    from_nodes/1,
    from_nodes/2,
    to_nodes/1,
    leaves/1,
    member/2,
    members/1,
    resolution/2,
    hash/2,
    hash/3,
    add/2,
    add/3,
    seat/1,
    update/3,
    remove/2,
    key/2,
    keys/1,
    fresh/2,
    filtered/2,
    rekey/4,
    place/3,
    distinct/1,
    validate/3
]).

-export_type([t/0]).

-define(LEAVES, 65536).

-doc "A ratchet tree. Use the functions here to read and change it.".
-opaque t() :: #{leaves := pos_integer(), nodes := nodes()}.

-type nodes() :: #{fuin_tree_math:index() => fuin_wire:tree_node()}.

-type hashes() :: #{fuin_tree_math:index() => binary()}.

-doc "The tree of a group with one member.".
-spec new(fuin_wire:leaf_node()) -> t().
new(Leaf) ->
    #{leaves => 1, nodes => #{0 => copied({leaf, Leaf})}}.

-doc "`from_nodes/2` for a tree of at most 65536 leaves.".
-spec from_nodes(fuin_wire:ratchet_tree()) -> {ok, t()} | {error, invalid_tree | too_large}.
from_nodes(List) ->
    from_nodes(List, ?LEAVES).

-doc """
Builds a tree from the nodes of a `ratchet_tree` extension. The list must end
in a node that is in use, and a leaf may only sit at an even place and a
parent at an odd one. This checks the shape and nothing else.

A tree of more than `Limit` leaves is refused. What a tree costs to hash and
to validate grows with its leaves, in use or not, and a megabyte of blank
nodes is half a million of them.
""".
-spec from_nodes(fuin_wire:ratchet_tree(), pos_integer()) ->
    {ok, t()} | {error, invalid_tree | too_large}.
from_nodes(List, Limit) ->
    case length(List) > 2 * Limit - 1 of
        true -> {error, too_large};
        false -> shaped(List)
    end.

shaped(List) ->
    Nodes = indexed(0, List),
    Misplaced = [Index || {Index, {Kind, _}} <- Nodes, Kind =/= kind(Index)],
    case List =/= [] andalso lists:last(List) =/= undefined andalso Misplaced =:= [] of
        true -> {ok, #{leaves => leaves_for(length(List), 1), nodes => maps:from_list(Nodes)}};
        false -> {error, invalid_tree}
    end.

-spec indexed(fuin_tree_math:index(), fuin_wire:ratchet_tree()) ->
    [{fuin_tree_math:index(), fuin_wire:tree_node()}].
indexed(_, []) -> [];
indexed(Index, [undefined | Rest]) -> indexed(Index + 1, Rest);
indexed(Index, [Node | Rest]) -> [{Index, copied(Node)} | indexed(Index + 1, Rest)].

%% A tree outlives the message its nodes came in, and a binary cut out of that
%% message keeps all of it alive. Every binary the tree holds is its own.
-spec copied(fuin_wire:tree_node()) -> fuin_wire:tree_node().
copied({parent, #{encryption_key := Key, parent_hash := Hash} = Parent}) ->
    {parent, Parent#{encryption_key := binary:copy(Key), parent_hash := binary:copy(Hash)}};
copied({leaf, Leaf}) ->
    #{
        encryption_key := EncryptionKey,
        signature_key := SignatureKey,
        credential := Credential,
        source := Source,
        extensions := Extensions,
        signature := Signature
    } = Leaf,
    {leaf, Leaf#{
        encryption_key := binary:copy(EncryptionKey),
        signature_key := binary:copy(SignatureKey),
        credential := own(Credential),
        source := own(Source),
        extensions := [{Type, binary:copy(Data)} || {Type, Data} <:- Extensions],
        signature := binary:copy(Signature)
    }}.

-spec own
    (fuin_wire:credential()) -> fuin_wire:credential();
    (fuin_wire:leaf_source()) -> fuin_wire:leaf_source().
own({basic, Identity}) -> {basic, binary:copy(Identity)};
own({x509, Certificates}) -> {x509, [binary:copy(Each) || Each <:- Certificates]};
own({commit, ParentHash}) -> {commit, binary:copy(ParentHash)};
own(Source) -> Source.

kind(Index) when Index rem 2 =:= 0 -> leaf;
kind(_) -> parent.

leaves_for(Count, Leaves) when 2 * Leaves - 1 >= Count -> Leaves;
leaves_for(Count, Leaves) -> leaves_for(Count, 2 * Leaves).

-doc """
The tree as the list of nodes a ratchet tree extension holds, blank ones
`undefined`, without blank nodes at the end.
""".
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

-doc "The leaf node at a leaf index. `no_member` for a blank leaf or one outside the tree.".
-spec member(t(), integer()) -> {ok, fuin_wire:leaf_node()} | {error, no_member}.
member(#{nodes := Nodes}, Leaf) ->
    case Nodes of
        #{2 * Leaf := {leaf, Node}} -> {ok, Node};
        #{} -> {error, no_member}
    end.

-doc "The leaves in use, by leaf index, in order.".
-spec members(t()) -> [{Leaf :: fuin_wire:u32(), fuin_wire:leaf_node()}].
members(#{nodes := Nodes}) ->
    [{Index div 2, Node} || Index := {leaf, Node} <- maps:iterator(Nodes, ordered)].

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
hash(Suite, #{leaves := Leaves, nodes := Nodes}, Index) ->
    true = fuin_tree_math:in_tree(Index, Leaves),
    {Hash, none} = hashed(Suite, Nodes, Index, none),
    Hash.

%% The tree hash of a subtree. Handed a map, it also notes the hash of every
%% subtree inside it.
-spec hashed(fuin_suite:t(), nodes(), fuin_tree_math:index(), none | hashes()) ->
    {binary(), none | hashes()}.
hashed(Suite, Nodes, Index, Hashes) ->
    case fuin_tree_math:level(Index) of
        0 ->
            Hash = leaf_hash(Suite, Index div 2, maps:get(Index, Nodes, undefined)),
            {Hash, noted(Hashes, Index, Hash)};
        _ ->
            {Left, Hashes1} = hashed(Suite, Nodes, fuin_tree_math:left(Index), Hashes),
            {Right, Hashes2} = hashed(Suite, Nodes, fuin_tree_math:right(Index), Hashes1),
            Hash = node_hash(Suite, maps:get(Index, Nodes, undefined), Left, Right),
            {Hash, noted(Hashes2, Index, Hash)}
    end.

-spec noted(none | hashes(), fuin_tree_math:index(), binary()) -> none | hashes().
noted(none, _, _) -> none;
noted(Hashes, Index, Hash) -> Hashes#{Index => Hash}.

-spec leaf_hash(fuin_suite:t(), fuin_wire:u32(), fuin_wire:tree_node() | undefined) -> binary().
leaf_hash(Suite, Leaf, {leaf, Node}) ->
    fuin_suite:hash(Suite, fuin_encode:leaf_hash_input(Leaf, Node));
leaf_hash(Suite, Leaf, undefined) ->
    fuin_suite:hash(Suite, fuin_encode:leaf_hash_input(Leaf, undefined)).

-spec node_hash(fuin_suite:t(), fuin_wire:tree_node() | undefined, binary(), binary()) ->
    binary().
node_hash(Suite, {parent, Node}, Left, Right) ->
    fuin_suite:hash(Suite, fuin_encode:node_hash_input(Node, Left, Right));
node_hash(Suite, undefined, Left, Right) ->
    fuin_suite:hash(Suite, fuin_encode:node_hash_input(undefined, Left, Right)).

-doc """
Puts a new member in the leftmost blank leaf, or in a new leaf if there is
none, section 12.1.1. The parents above it list it as unmerged: they hold keys
it was never sent.
""".
-spec add(t(), fuin_wire:leaf_node()) -> {Leaf :: fuin_wire:u32(), t()}.
add(Tree, Node) ->
    add(Tree, Node, 0).

-doc """
`add/2` for whoever adds several members in a row and knows that no leaf
before `From` is blank: the leaf the last one got, plus one. The search for a
blank leaf starts there.
""".
-spec add(t(), fuin_wire:leaf_node(), From :: fuin_wire:u32()) ->
    {Leaf :: fuin_wire:u32(), t()}.
add(#{leaves := Leaves, nodes := Nodes}, Node, From) when From =< Leaves ->
    {Leaf, Grown} = free(From, Leaves, Nodes),
    Above = fuin_tree_math:direct_path(2 * Leaf, Grown),
    {Leaf, #{
        leaves => Grown, nodes => unmerge(Above, Leaf, Nodes#{2 * Leaf => copied({leaf, Node})})
    }}.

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

-spec free(fuin_wire:u32(), pos_integer(), nodes()) -> {fuin_wire:u32(), pos_integer()}.
free(Leaves, Leaves, _) -> {Leaves, 2 * Leaves};
free(Leaf, Leaves, Nodes) when is_map_key(2 * Leaf, Nodes) -> free(Leaf + 1, Leaves, Nodes);
free(Leaf, Leaves, _) -> {Leaf, Leaves}.

-doc """
The leaf a new member would get, and the tree with room for it: the leftmost
blank leaf, or a new one. The leaf stays blank. For someone who comes in by a
commit of its own, section 12.4.3.2: `rekey/4` and `place/3` then set the
leaf and all above it, so nothing is listed as unmerged.
""".
-spec seat(t()) -> {Leaf :: fuin_wire:u32(), t()}.
seat(#{leaves := Leaves, nodes := Nodes} = Tree) ->
    {Leaf, Grown} = free(0, Leaves, Nodes),
    {Leaf, Tree#{leaves := Grown}}.

-doc """
Replaces a member's leaf and blanks the parents above it, section 12.1.2.
Fails for a leaf that is not a member.
""".
-spec update(t(), fuin_wire:u32(), fuin_wire:leaf_node()) -> t().
update(#{leaves := Leaves, nodes := Nodes} = Tree, Leaf, Node) when is_map_key(2 * Leaf, Nodes) ->
    Blanked = blank(Leaves, Nodes, Leaf),
    Tree#{nodes := Blanked#{2 * Leaf => copied({leaf, Node})}}.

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

-doc "The encryption key of a node.".
-spec key(t(), fuin_tree_math:index()) -> {ok, binary()} | {error, blank}.
key(#{nodes := Nodes}, Index) ->
    case Nodes of
        #{Index := {_, #{encryption_key := Key}}} -> {ok, Key};
        #{} -> {error, blank}
    end.

-doc "The encryption key of every node that is in use.".
-spec keys(t()) -> [binary()].
keys(#{nodes := Nodes}) ->
    [Key || _ := {_, #{encryption_key := Key}} <- Nodes].

-doc "Whether these encryption keys differ from each other and from every key in the tree.".
-spec fresh(t(), [binary()]) -> boolean().
fresh(Tree, Keys) ->
    Held = #{Key => [] || Key <- keys(Tree)},
    not repeated(Keys) andalso [] =:= [Key || Key <- Keys, is_map_key(Key, Held)].

-doc """
The filtered direct path of a leaf, section 4.1.2: its ancestors from the
lowest up, each with its child on the other side. An ancestor whose other side
has nobody in it is left out.
""".
-spec filtered(t(), fuin_wire:u32()) ->
    [{Parent :: fuin_tree_math:index(), Copath :: fuin_tree_math:index()}].
filtered(#{leaves := Leaves} = Tree, Leaf) ->
    [
        {Parent, Copath}
     || {Child, Parent} <- pairs(2 * Leaf, fuin_tree_math:direct_path(2 * Leaf, Leaves)),
        Copath <- [fuin_tree_math:sibling(Child, Leaves)],
        resolve(Tree, Copath) =/= []
    ].

pairs(_, []) -> [];
pairs(Child, [Parent | Above]) -> [{Child, Parent} | pairs(Parent, Above)].

-doc """
Gives the parents on the filtered direct path of a leaf the keys of an update
path, lowest first, and blanks the rest of its direct path, section 7.5. The
parent hash that comes back is the one the leaf of that path must carry.
""".
-spec rekey(fuin_suite:t(), t(), fuin_wire:u32(), [binary()]) ->
    {ok, t(), ParentHash :: binary()} | {error, path}.
rekey(Suite, #{leaves := Leaves, nodes := Nodes} = Tree, Leaf, Keys) ->
    Filtered = filtered(Tree, Leaf),
    case length(Filtered) =:= length(Keys) of
        true ->
            Blanked = maps:without(fuin_tree_math:direct_path(2 * Leaf, Leaves), Nodes),
            {Set, Hash} = keyed(Suite, Tree, Filtered, Keys, Blanked),
            {ok, Tree#{nodes := Set}, Hash};
        false ->
            {error, path}
    end.

%% Each parent carries the parent hash of the one above it, so the top one is
%% set first.
-spec keyed(
    fuin_suite:t(),
    t(),
    [{fuin_tree_math:index(), fuin_tree_math:index()}],
    [binary()],
    nodes()
) -> {nodes(), binary()}.
keyed(_, _, [], [], Nodes) ->
    {Nodes, <<>>};
keyed(Suite, Tree, [{Index, Copath} | Above], [Key | Keys], Nodes) ->
    {Set, Hash} = keyed(Suite, Tree, Above, Keys, Nodes),
    Node = #{encryption_key => binary:copy(Key), parent_hash => Hash, unmerged_leaves => []},
    {Set#{Index => {parent, Node}}, parent_hash(Suite, Node, hash(Suite, Tree, Copath))}.

-doc """
Sets a leaf and leaves the parents above it as they are. For the leaf of an
update path, after `rekey/4`: a member's own, or the blank one `seat/1` found.
Fails for a leaf the tree has no place for.
""".
-spec place(t(), fuin_wire:u32(), fuin_wire:leaf_node()) -> t().
place(#{leaves := Leaves, nodes := Nodes} = Tree, Leaf, Node) when
    is_integer(Leaf), Leaf >= 0, Leaf < Leaves
->
    Tree#{nodes := Nodes#{2 * Leaf => copied({leaf, Node})}}.

-doc """
Checks a tree that came from someone else, as section 12.4.3.1 asks of a
member who joins:

- no two members share a signature key, and no two nodes share an encryption
  key;
- every encryption key is one that can be encrypted to;
- every leaf in use is signed by its own signature key, which is in the
  encoding of the suite, for this group and this place in the tree;
- the unmerged leaves of a parent are in increasing order, each is a member
  below it, and each is also listed by every parent in use between the two;
- every parent in use is covered by a parent hash that a member signed.

It does not check that a member's credential or capabilities suit the group.
Nor does it tie a leaf from a key package to its place in the tree: only the
tree hash the group signed does that.
""".
-spec validate(fuin_suite:t(), t(), binary()) ->
    ok
    | {error,
        duplicate_key
        | invalid_key
        | unmerged_leaves
        | signature_key
        | signature
        | parent_hash}.
validate(Suite, Tree, GroupId) ->
    maybe
        ok ?= distinct(Tree),
        ok ?= usable(Suite, Tree),
        ok ?= listed(Tree),
        ok ?= signed(Suite, members(Tree), GroupId),
        chained(Suite, Tree)
    end.

-doc "Whether no two members share a signature key and no two nodes an encryption key.".
-spec distinct(t()) -> ok | {error, duplicate_key}.
distinct(Tree) ->
    Signature = [Key || {_, #{signature_key := Key}} <- members(Tree)],
    case repeated(Signature) orelse repeated(keys(Tree)) of
        true -> {error, duplicate_key};
        false -> ok
    end.

repeated(Keys) -> length(lists:usort(Keys)) =/= length(Keys).

usable(Suite, #{nodes := Nodes}) ->
    Bad = [
        Index
     || Index := {_, #{encryption_key := Key}} <- Nodes, not fuin_hpke:valid(Suite, Key)
    ],
    passed(Bad, invalid_key).

listed(#{leaves := Leaves, nodes := Nodes}) ->
    Bad = [
        Index
     || Index := {parent, #{unmerged_leaves := Listed}} <- Nodes,
        not increasing(Listed) orelse
            [] =/= [Leaf || Leaf <- Listed, not listed(Leaves, Nodes, Index, Leaf)]
    ],
    passed(Bad, unmerged_leaves).

passed([], _) -> ok;
passed([_ | _], Reason) -> {error, Reason}.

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

below(Index, Above) -> fuin_tree_math:below(Index, Above).

signed(_, [], _) ->
    ok;
signed(Suite, [{Leaf, #{signature_key := Key} = Node} | Rest], GroupId) ->
    maybe
        true ?= fuin_suite:encoded(Suite, Key) orelse {error, signature_key},
        true ?= fuin_leaf_node:verify(Suite, Node, {GroupId, Leaf}) orelse {error, signature},
        signed(Suite, Rest, GroupId)
    else
        {error, Reason} -> {error, Reason}
    end.

chained(Suite, #{leaves := Leaves, nodes := Nodes} = Tree) ->
    {_, Hashes} = hashed(Suite, Nodes, fuin_tree_math:root(Leaves), #{}),
    covered(Suite, Tree, Hashes, [Index || Index := {parent, _} <- Nodes]).

%% Section 7.9.2. A parent is covered when a node below it, on one side,
%% carries the parent hash of this parent taken over the other side, and that
%% node is all that stands in for its side apart from the leaves added since.
covered(_, _, _, []) ->
    ok;
covered(Suite, Tree, Hashes, [Parent | Rest]) ->
    Left = fuin_tree_math:left(Parent),
    Right = fuin_tree_math:right(Parent),
    case
        linked(Suite, Tree, Hashes, Parent, Left, Right) orelse
            linked(Suite, Tree, Hashes, Parent, Right, Left)
    of
        true -> covered(Suite, Tree, Hashes, Rest);
        false -> {error, parent_hash}
    end.

linked(Suite, #{nodes := Nodes} = Tree, Hashes, Parent, Child, Sibling) ->
    #{Parent := {parent, #{unmerged_leaves := Unmerged} = Node}} = Nodes,
    Resolution = resolve(Tree, Child),
    Since = [2 * Leaf || Leaf <- Unmerged, below(2 * Leaf, Child)],
    case Resolution -- Since of
        [Index] ->
            Under = [2 * Leaf || Leaf <- Unmerged, below(2 * Leaf, Sibling)],
            Joined = maps:from_keys(Unmerged, true),
            Original = original(Suite, Nodes, Hashes, Sibling, Under, Joined),
            lists:sort(Resolution) =:= lists:sort([Index | Since]) andalso
                same(carried(maps:get(Index, Nodes)), parent_hash(Suite, Node, Original));
        _ ->
            false
    end.

%% The tree hash a subtree had before some leaves joined: with those leaves
%% blank and in no list of unmerged leaves. `Under` are the ones below this
%% node. Where there are none, the hash is the one the subtree has now.
-spec original(
    fuin_suite:t(),
    nodes(),
    hashes(),
    fuin_tree_math:index(),
    [fuin_tree_math:index()],
    #{fuin_wire:u32() => true}
) -> binary().
original(_, _, Hashes, Index, [], _) ->
    maps:get(Index, Hashes);
original(Suite, Nodes, Hashes, Index, Under, Joined) ->
    case fuin_tree_math:level(Index) of
        0 ->
            leaf_hash(Suite, Index div 2, undefined);
        _ ->
            Left = original(
                Suite,
                Nodes,
                Hashes,
                fuin_tree_math:left(Index),
                [L || L <- Under, L < Index],
                Joined
            ),
            Right = original(
                Suite,
                Nodes,
                Hashes,
                fuin_tree_math:right(Index),
                [L || L <- Under, L > Index],
                Joined
            ),
            node_hash(Suite, before(maps:get(Index, Nodes, undefined), Joined), Left, Right)
    end.

-spec before(fuin_wire:tree_node() | undefined, #{fuin_wire:u32() => true}) ->
    fuin_wire:tree_node() | undefined.
before({parent, #{unmerged_leaves := Listed} = Parent}, Joined) ->
    {parent, Parent#{unmerged_leaves := [Leaf || Leaf <- Listed, not is_map_key(Leaf, Joined)]}};
before(undefined, _) ->
    undefined.

parent_hash(Suite, #{encryption_key := Key, parent_hash := Above}, Original) ->
    fuin_suite:hash(Suite, fuin_encode:parent_hash_input(Key, Above, Original)).

carried({parent, #{parent_hash := Hash}}) -> Hash;
carried({leaf, #{source := {commit, Hash}}}) -> Hash;
carried({leaf, _}) -> none.

same(none, _) -> false;
same(Hash, Expected) -> fuin_suite:equal(Hash, Expected).
