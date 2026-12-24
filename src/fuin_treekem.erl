-module(fuin_treekem).
-moduledoc """
TreeKEM, RFC 9420 sections 7.4 to 7.6: how a commit gives the group a new
secret that a removed member cannot learn.

The committer picks a fresh secret for each parent on its filtered direct
path, each derived from the one below, and encrypts each to the members under
the other child of that parent. A member decrypts the one meant for it and
derives the rest up to the root. What comes after the last one is the commit
secret.

The private keys a member holds are a map from node index to HPKE private key.
It is secret: see ADR 0002. A function here that fails, fails with `badarg`
and nothing else.

The group context handed in is the provisional one of section 12.4.2: the
new epoch and the new extensions, with the confirmed transcript hash of the
epoch that ends. Its tree hash is set here, from the tree as the update path
leaves it. What comes back is still provisional: the key schedule takes the
context only once the confirmed transcript hash is the new one.
""".

-export([key_pair/2, encap/8, decap/8, join/6]).

-export_type([keys/0, sent/0, received/0]).

-doc "The private keys a member holds, by node index. A secret, see ADR 0002.".
-type keys() :: #{fuin_tree_math:index() => binary()}.

-doc """
What `encap/8` gives the committer: the update path to send, the tree and keys
with it merged, the commit secret, the provisional group context with its new
tree hash, and the path secrets for the Welcome.
""".
-type sent() :: #{
    path := fuin_wire:update_path(),
    tree := fuin_tree:t(),
    keys := keys(),
    commit_secret := binary(),
    context := fuin_wire:group_context(),
    path_secrets := [{fuin_tree_math:index(), binary()}]
}.

-doc """
What `decap/8` gives a member that takes an update path: the tree and keys
with it merged, the commit secret and the provisional group context with its
new tree hash.
""".
-type received() :: #{
    tree := fuin_tree:t(),
    keys := keys(),
    commit_secret := binary(),
    context := fuin_wire:group_context()
}.

-doc "The key pair of a node, from its path secret.".
-spec key_pair(fuin_suite:t(), binary()) -> fuin_hpke:key_pair().
key_pair(Suite, PathSecret) ->
    try
        fuin_hpke:derive_key_pair(Suite, fuin_crypto:derive_secret(Suite, PathSecret, ~"node"))
    catch
        error:_ -> error(badarg)
    end.

-doc """
Makes an update path for the member at `Leaf`. `Template` is its new leaf
node; the encryption key, the source and the signature are set here.
`Excluded` are the leaves this commit adds: they learn the secret from the
Welcome and get no ciphertext.

`path_secrets` in the result are for the Welcome: a new member is sent the
one of the lowest parent it shares with the committer. They are of no other
use and are to be dropped once the Welcome is made.

Fails if the signature key is not the one of the leaf.
""".
-spec encap(
    fuin_suite:t(),
    fuin_tree:t(),
    keys(),
    fuin_wire:u32(),
    fuin_wire:leaf_node(),
    binary(),
    fuin_wire:group_context(),
    [fuin_wire:u32()]
) -> sent().
encap(Suite, Tree, Keys, Leaf, Template, SignatureKey, Context, Excluded) ->
    try
        true = is_map(Keys),
        #{group_id := GroupId} = Context,
        Filtered = fuin_tree:filtered(Tree, Leaf),
        Random = crypto:strong_rand_bytes(fuin_suite:nh(Suite)),
        {Secrets, Commit} = secrets(Suite, Random, length(Filtered)),
        Pairs = [key_pair(Suite, Secret) || Secret <- Secrets],
        {ok, Tree1, ParentHash} = fuin_tree:rekey(
            Suite, Tree, Leaf, [Public || {Public, _} <- Pairs]
        ),
        {LeafPublic, LeafPrivate} = fuin_hpke:derive_key_pair(
            Suite, crypto:strong_rand_bytes(fuin_suite:nh(Suite))
        ),
        Signed = fuin_leaf_node:sign(
            Suite,
            SignatureKey,
            Template#{encryption_key := LeafPublic, source := {commit, ParentHash}},
            {GroupId, Leaf}
        ),
        true = fuin_leaf_node:verify(Suite, Signed, {GroupId, Leaf}),
        Tree2 = fuin_tree:place(Tree1, Leaf, Signed),
        Context1 = Context#{tree_hash := fuin_tree:hash(Suite, Tree2)},
        Info = fuin_encode:group_context(Context1),
        Nodes = [
            #{
                encryption_key => Public,
                encrypted_path_secret => [
                    sealed(Suite, Tree2, Index, Info, Secret)
                 || Index <- recipients(Tree2, Copath, Excluded)
                ]
            }
         || {{_, Copath}, {{Public, _}, Secret}} <- paired(Filtered, paired(Pairs, Secrets))
        ],
        Parents = [Parent || {Parent, _} <- Filtered],
        Held = maps:from_list(paired(Parents, [Private || {_, Private} <- Pairs])),
        #{
            path => #{leaf_node => Signed, nodes => Nodes},
            tree => Tree2,
            keys => maps:merge(kept(Tree2, Leaf, Keys), Held#{2 * Leaf => LeafPrivate}),
            commit_secret => Commit,
            context => Context1,
            path_secrets => paired(Parents, Secrets)
        }
    catch
        error:_ -> error(badarg)
    end.

-spec paired([A], [B]) -> [{A, B}].
paired([], []) -> [];
paired([A | As], [B | Bs]) -> [{A, B} | paired(As, Bs)].

-spec secrets(fuin_suite:t(), binary(), non_neg_integer()) -> {[binary()], binary()}.
secrets(_, Secret, 0) ->
    {[], Secret};
secrets(Suite, Secret, Count) ->
    {Above, Commit} = secrets(Suite, fuin_crypto:derive_secret(Suite, Secret, ~"path"), Count - 1),
    {[Secret | Above], Commit}.

recipients(Tree, Copath, Excluded) ->
    fuin_tree:resolution(Tree, Copath) -- [2 * Leaf || Leaf <- Excluded].

sealed(Suite, Tree, Index, Info, Secret) ->
    {ok, Public} = fuin_tree:key(Tree, Index),
    {ok, KemOutput, Ciphertext} = fuin_crypto:encrypt_with_label(
        Suite, Public, ~"UpdatePathNode", Info, Secret
    ),
    {KemOutput, Ciphertext}.

%% The keys that are still of use after an update path: those of nodes that
%% are in use and that the path did not replace. A node a proposal blanked
%% before the path, or the path itself blanked, has no key to hold.
-spec kept(fuin_tree:t(), fuin_wire:u32(), keys()) -> keys().
kept(Tree, Sender, Keys) ->
    Replaced = [2 * Sender | fuin_tree_math:direct_path(2 * Sender, fuin_tree:leaves(Tree))],
    maps:from_list([
        {Index, Key}
     || {Index, Key} <- maps:to_list(Keys),
        not lists:member(Index, Replaced),
        {ok, _} <- [fuin_tree:key(Tree, Index)]
    ]).

-doc """
Takes the update path of the member at `Sender` as the member at `Me`: checks
the new leaf and the parent hash, merges the path into the tree, decrypts the
path secret meant for this member and checks that the keys derived from it are
the ones in the path.

The caller checks the rest of what section 7.3 asks of the new leaf.
""".
-spec decap(
    fuin_suite:t(),
    fuin_tree:t(),
    keys(),
    fuin_wire:u32(),
    fuin_wire:u32(),
    fuin_wire:update_path(),
    fuin_wire:group_context(),
    [fuin_wire:u32()]
) ->
    {ok, received()}
    | {error,
        leaf
        | signature
        | duplicate_key
        | invalid_key
        | path
        | parent_hash
        | no_key
        | decrypt
        | path_secret}.
decap(Suite, Tree, Keys, Me, Sender, Path, Context, Excluded) ->
    try
        true = is_map(Keys),
        #{leaf_node := Leaf, nodes := Nodes} = Path,
        #{group_id := GroupId} = Context,
        Public = [maps:get(encryption_key, Node) || Node <- Nodes],
        Filtered = fuin_tree:filtered(Tree, Sender),
        maybe
            #{source := {commit, ParentHash}, encryption_key := LeafKey} ?= Leaf,
            ok ?= check(fuin_leaf_node:verify(Suite, Leaf, {GroupId, Sender}), signature),
            ok ?= check(fuin_tree:fresh(Tree, [LeafKey | Public]), duplicate_key),
            ok ?= check([] =:= unusable(Suite, [LeafKey | Public]), invalid_key),
            {ok, Tree1, Expected} ?= fuin_tree:rekey(Suite, Tree, Sender, Public),
            ok ?= check(fuin_suite:equal(ParentHash, Expected), parent_hash),
            Tree2 = fuin_tree:place(Tree1, Sender, Leaf),
            Sent = paired(Filtered, Nodes),
            ok ?= check(counted(Tree2, Sent, Excluded), path),
            Context1 = Context#{tree_hash := fuin_tree:hash(Suite, Tree2)},
            Info = fuin_encode:group_context(Context1),
            {ok, Secret, Above} ?= opened(Suite, Tree2, Keys, Me, Sent, Excluded, Info),
            {Secrets, Commit} = secrets(Suite, Secret, length(Above)),
            Pairs = [key_pair(Suite, Each) || Each <- Secrets],
            ok ?=
                check(
                    [Key || {Key, _} <- Pairs] =:=
                        [Key || {_, #{encryption_key := Key}} <- Above],
                    path_secret
                ),
            Held = maps:from_list(
                paired([Parent || {{Parent, _}, _} <- Above], [Key || {_, Key} <- Pairs])
            ),
            {ok, #{
                tree => Tree2,
                keys => maps:merge(kept(Tree2, Sender, Keys), Held),
                commit_secret => Commit,
                context => Context1
            }}
        else
            #{} -> {error, leaf};
            {error, Reason} -> {error, Reason}
        end
    catch
        error:_ -> error(badarg)
    end.

unusable(Suite, Keys) ->
    [Key || Key <- Keys, not fuin_hpke:valid(Suite, Key)].

check(true, _) -> ok;
check(false, Reason) -> {error, Reason}.

counted(Tree, Sent, Excluded) ->
    [] =:=
        [
            Parent
         || {{Parent, Copath}, Node} <- Sent,
            length(recipients(Tree, Copath, Excluded)) =/=
                length(maps:get(encrypted_path_secret, Node))
        ].

%% The path secret is in the first parent that has this member under its other
%% child, encrypted to a node whose key this member holds.
opened(_, _, _, _, [], _, _) ->
    {error, no_key};
opened(Suite, Tree, Keys, Me, [{{_, Copath}, Node} | Above] = Sent, Excluded, Info) ->
    case fuin_tree_math:below(2 * Me, Copath) of
        true ->
            #{encrypted_path_secret := Ciphertexts} = Node,
            Size = fuin_suite:nh(Suite),
            Mine = [
                {maps:get(Index, Keys), Ciphertext}
             || {Index, Ciphertext} <- paired(recipients(Tree, Copath, Excluded), Ciphertexts),
                is_map_key(Index, Keys)
            ],
            case Mine of
                [{Private, {KemOutput, Ciphertext}} | _] ->
                    case
                        fuin_crypto:decrypt_with_label(
                            Suite, Private, ~"UpdatePathNode", Info, KemOutput, Ciphertext
                        )
                    of
                        {ok, Secret} when byte_size(Secret) =:= Size -> {ok, Secret, Sent};
                        {ok, _} -> {error, path_secret};
                        {error, _} -> {error, decrypt}
                    end;
                [] ->
                    {error, no_key}
            end;
        false ->
            opened(Suite, Tree, Keys, Me, Above, Excluded, Info)
    end.

-doc """
Gives a new member the keys it shares with the committer, from the path secret
in its Welcome: the key of the lowest parent the two leaves share, and of
every parent in use above it. Each must be the key the tree holds, and each
must be a node the commit set: one that stands for all below it, with no
unmerged leaves. A key from before the member joined is not one it may hold.
""".
-spec join(
    fuin_suite:t(), fuin_tree:t(), keys(), fuin_wire:u32(), fuin_wire:u32(), binary()
) -> {ok, keys()} | {error, path_secret}.
join(Suite, Tree, Keys, Me, Signer, PathSecret) ->
    try
        true = is_map(Keys) andalso is_binary(PathSecret),
        Leaves = fuin_tree:leaves(Tree),
        Mine = fuin_tree_math:direct_path(2 * Me, Leaves),
        Common = [
            Index
         || Index <- fuin_tree_math:direct_path(2 * Signer, Leaves), lists:member(Index, Mine)
        ],
        Shared = [{Index, Key} || Index <- Common, {ok, Key} <- [fuin_tree:key(Tree, Index)]],
        {Secrets, _} = secrets(Suite, PathSecret, length(Shared)),
        Pairs = [key_pair(Suite, Secret) || Secret <- Secrets],
        case
            byte_size(PathSecret) =:= fuin_suite:nh(Suite) andalso set(Tree, Common, Shared) andalso
                [Key || {Key, _} <- Pairs] =:= [Key || {_, Key} <- Shared]
        of
            true ->
                Held = maps:from_list(
                    paired([Index || {Index, _} <- Shared], [Key || {_, Key} <- Pairs])
                ),
                {ok, maps:merge(Keys, Held)};
            false ->
                {error, path_secret}
        end
    catch
        error:_ -> error(badarg)
    end.

%% Whether the lowest parent the two share is in use, and it and every parent
%% in use above it stand for all below them.
set(Tree, [Lowest | _], [{Lowest, _} | _] = Shared) ->
    [] =:= [Index || {Index, _} <- Shared, fuin_tree:resolution(Tree, Index) =/= [Index]];
set(_, _, _) ->
    false.
