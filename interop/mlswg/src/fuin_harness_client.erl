-module(fuin_harness_client).
-moduledoc "The gRPC service of the working group's interop harness, answered by fuin.".
-behaviour(mls_client_mls_client_bhvr).

-export([
    name/2,
    supported_ciphersuites/2,
    create_group/2,
    create_key_package/2,
    join_group/2,
    external_join/2,
    group_info/2,
    state_auth/2,
    export/2,
    protect/2,
    unprotect/2,
    store_psk/2,
    add_proposal/2,
    update_proposal/2,
    remove_proposal/2,
    external_psk_proposal/2,
    resumption_psk_proposal/2,
    group_context_extensions_proposal/2,
    commit/2,
    handle_commit/2,
    handle_pending_commit/2,
    re_init_proposal/2,
    re_init_commit/2,
    handle_pending_re_init_commit/2,
    handle_re_init_commit/2,
    re_init_welcome/2,
    handle_re_init_welcome/2,
    create_branch/2,
    handle_branch/2,
    new_member_add_proposal/2,
    create_external_signer/2,
    add_external_signer/2,
    external_signer_proposal/2,
    free/2
]).

-define(INVALID_ARGUMENT, ~"3").
-define(NOT_FOUND, ~"5").
-define(UNIMPLEMENTED, ~"12").
-define(INTERNAL, ~"13").

name(Ctx, Request) -> answer(Ctx, name, Request).
supported_ciphersuites(Ctx, Request) -> answer(Ctx, supported_ciphersuites, Request).
create_group(Ctx, Request) -> answer(Ctx, create_group, Request).
create_key_package(Ctx, Request) -> answer(Ctx, create_key_package, Request).
join_group(Ctx, Request) -> answer(Ctx, join_group, Request).
state_auth(Ctx, Request) -> answer(Ctx, state_auth, Request).
export(Ctx, Request) -> answer(Ctx, export, Request).
protect(Ctx, Request) -> answer(Ctx, protect, Request).
unprotect(Ctx, Request) -> answer(Ctx, unprotect, Request).
store_psk(Ctx, Request) -> answer(Ctx, store_psk, Request).
add_proposal(Ctx, Request) -> answer(Ctx, add_proposal, Request).
update_proposal(Ctx, Request) -> answer(Ctx, update_proposal, Request).
remove_proposal(Ctx, Request) -> answer(Ctx, remove_proposal, Request).
external_psk_proposal(Ctx, Request) -> answer(Ctx, external_psk_proposal, Request).
resumption_psk_proposal(Ctx, Request) -> answer(Ctx, resumption_psk_proposal, Request).
group_context_extensions_proposal(Ctx, Request) ->
    answer(Ctx, group_context_extensions_proposal, Request).
commit(Ctx, Request) -> answer(Ctx, commit, Request).
handle_commit(Ctx, Request) -> answer(Ctx, handle_commit, Request).
handle_pending_commit(Ctx, Request) -> answer(Ctx, handle_pending_commit, Request).
free(Ctx, Request) -> answer(Ctx, free, Request).

-spec external_join(ctx:t(), map()) -> no_return().
external_join(_Ctx, _Request) -> refused(~"external commits").

-spec group_info(ctx:t(), map()) -> no_return().
group_info(_Ctx, _Request) -> refused(~"external commits").

-spec re_init_proposal(ctx:t(), map()) -> no_return().
re_init_proposal(_Ctx, _Request) -> refused(~"ReInit").

-spec re_init_commit(ctx:t(), map()) -> no_return().
re_init_commit(_Ctx, _Request) -> refused(~"ReInit").

-spec handle_pending_re_init_commit(ctx:t(), map()) -> no_return().
handle_pending_re_init_commit(_Ctx, _Request) -> refused(~"ReInit").

-spec handle_re_init_commit(ctx:t(), map()) -> no_return().
handle_re_init_commit(_Ctx, _Request) -> refused(~"ReInit").

-spec re_init_welcome(ctx:t(), map()) -> no_return().
re_init_welcome(_Ctx, _Request) -> refused(~"ReInit").

-spec handle_re_init_welcome(ctx:t(), map()) -> no_return().
handle_re_init_welcome(_Ctx, _Request) -> refused(~"ReInit").

-spec create_branch(ctx:t(), map()) -> no_return().
create_branch(_Ctx, _Request) -> refused(~"branching").

-spec handle_branch(ctx:t(), map()) -> no_return().
handle_branch(_Ctx, _Request) -> refused(~"branching").

-spec new_member_add_proposal(ctx:t(), map()) -> no_return().
new_member_add_proposal(_Ctx, _Request) -> refused(~"proposals from outside the group").

-spec create_external_signer(ctx:t(), map()) -> no_return().
create_external_signer(_Ctx, _Request) -> refused(~"proposals from outside the group").

-spec add_external_signer(ctx:t(), map()) -> no_return().
add_external_signer(_Ctx, _Request) -> refused(~"proposals from outside the group").

-spec external_signer_proposal(ctx:t(), map()) -> no_return().
external_signer_proposal(_Ctx, _Request) -> refused(~"proposals from outside the group").

answer(Ctx, Name, Request) ->
    case fuin_harness_server:call(Name, Request) of
        {ok, Response} -> {ok, Response, Ctx};
        {error, unknown_id} -> failed(?NOT_FOUND, ~"unknown_id");
        {error, Reason} -> failed(?INVALID_ARGUMENT, atom_to_binary(Reason));
        {crash, Where} -> failed(?INTERNAL, Where)
    end.

-spec refused(binary()) -> no_return().
refused(What) ->
    failed(?UNIMPLEMENTED, <<"fuin refuses ", What/binary, ", see ADR 0003">>).

%% grpcbox takes a failure as a throw. The return its behaviour asks for is
%% one it does not handle.
-spec failed(binary(), binary()) -> no_return().
failed(Status, Message) ->
    throw({grpc_error, {Status, Message}}).
