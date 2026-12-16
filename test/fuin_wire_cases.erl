-module(fuin_wire_cases).
-moduledoc """
The structs of the `messages` vectors, each with the decoder and encoder that
goes with it. Shared by the decoder and the encoder tests.

A proposal in the vectors is the bare body. Here it has its proposal type in
front, which is how it appears on the wire.
""".

-export([all/0, some/1, decode/2, encode/2]).

-export_type([kind/0]).

-type kind() ::
    message | ratchet_tree | group_secrets | proposal | commit.

-define(FIELDS, [
    {~"mls_welcome", message, <<>>},
    {~"mls_group_info", message, <<>>},
    {~"mls_key_package", message, <<>>},
    {~"ratchet_tree", ratchet_tree, <<>>},
    {~"group_secrets", group_secrets, <<>>},
    {~"add_proposal", proposal, <<1:16>>},
    {~"update_proposal", proposal, <<2:16>>},
    {~"remove_proposal", proposal, <<3:16>>},
    {~"pre_shared_key_proposal", proposal, <<4:16>>},
    {~"re_init_proposal", proposal, <<5:16>>},
    {~"external_init_proposal", proposal, <<6:16>>},
    {~"group_context_extensions_proposal", proposal, <<7:16>>},
    {~"commit", commit, <<>>},
    {~"public_message_application", message, <<>>},
    {~"public_message_proposal", message, <<>>},
    {~"public_message_commit", message, <<>>},
    {~"private_message", message, <<>>}
]).

-spec all() -> [{binary(), kind(), binary()}].
all() ->
    cases(fuin_vectors:load("messages")).

-spec some(pos_integer()) -> [{binary(), kind(), binary()}].
some(Count) ->
    cases(lists:sublist(fuin_vectors:load("messages"), Count)).

cases(Vectors) ->
    [
        {Field, Kind, <<Prefix/binary, (fuin_vectors:hex(V, Field))/binary>>}
     || V <- Vectors, {Field, Kind, Prefix} <- ?FIELDS
    ].

-spec decode(kind(), binary()) -> fuin_decode:result(term()).
decode(message, Bin) -> fuin_decode:message(Bin);
decode(ratchet_tree, Bin) -> fuin_decode:ratchet_tree(Bin);
decode(group_secrets, Bin) -> fuin_decode:group_secrets(Bin);
decode(proposal, Bin) -> fuin_decode:proposal(Bin);
decode(commit, Bin) -> fuin_decode:commit(Bin).

-spec encode(kind(), dynamic()) -> binary().
encode(message, Term) -> fuin_encode:message(Term);
encode(ratchet_tree, Term) -> fuin_encode:ratchet_tree(Term);
encode(group_secrets, Term) -> fuin_encode:group_secrets(Term);
encode(proposal, Term) -> fuin_encode:proposal(Term);
encode(commit, Term) -> fuin_encode:commit(Term).
