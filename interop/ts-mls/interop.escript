#!/usr/bin/env escript

main([Id, Dir]) ->
    try
        run(list_to_integer(Id), Dir),
        put_file(Dir, "erl_done", <<>>),
        io:format("fuin ok: done~n")
    catch
        Class:Reason:Stack ->
            put_file(Dir, "erl_failed", <<>>),
            io:format("fuin FAILED: ~p:~p~n~p~n", [Class, Reason, Stack]),
            halt(1)
    end.

put_file(Dir, Name, Bytes) ->
    Path = filename:join(Dir, Name),
    ok = file:write_file(Path ++ ".tmp", Bytes),
    ok = file:rename(Path ++ ".tmp", Path).

get_file(Dir, Name) -> get_file(Dir, Name, 1200).

get_file(_, Name, 0) ->
    error({timeout, Name});
get_file(Dir, Name, Left) ->
    case file:read_file(filename:join(Dir, Name)) of
        {ok, Bytes} ->
            Bytes;
        {error, enoent} ->
            timer:sleep(50),
            get_file(Dir, Name, Left - 1)
    end.

message(Dir, Name) ->
    case fuin_decode:message(get_file(Dir, Name)) of
        {ok, Message} -> Message;
        Other -> error({undecodable, Name, Other})
    end.

ok(What) -> io:format("fuin ok: ~s~n", [What]).

same(A, A, What) -> ok(What);
same(A, B, What) -> error({differs, What, binary:encode_hex(A), binary:encode_hex(B)}).

say(Dir, Group, Name, Data) ->
    {ok, Message, Next} = fuin_group:seal(Group, Data, #{}),
    put_file(Dir, Name, fuin_encode:message(Message)),
    Next.

read(Dir, Group, Name, Sender, Data) ->
    case fuin_group:handle(Group, message(Dir, Name), #{}) of
        {ok, {application, Sender, Data}, Next} ->
            ok([Name, " plaintext from ts-mls"]),
            Next;
        Other ->
            error({read, Name, element(1, Other), element(2, Other)})
    end.

apply_commit(Dir, Group, Name, Sender, Opts) ->
    case fuin_group:handle(Group, message(Dir, Name), Opts) of
        {ok, {commit, Sender}, Next} ->
            ok(["accepted ", Name]),
            Next;
        Other ->
            error({commit, Name, element(1, Other), element(2, Other)})
    end.

commit(Dir, Group, Name, Opts) ->
    {ok, #{commit := Commit, welcome := Welcome}, Staged} = fuin_group:commit(Group, Opts),
    {ok, Next} = fuin_group:merge(Staged),
    put_file(Dir, Name ++ "_commit", fuin_encode:message(Commit)),
    put_file(Dir, Name ++ "_auth", fuin_group:authenticator(Next)),
    {Next, Welcome}.

run(Id, Dir) ->
    {ok, Suite} = fuin_suite:find(Id),
    Now = erlang:system_time(second),
    Lifetime = {Now - 3600, Now + 30 * 86400},
    Psks = #{psks => #{~"shared" => ~"a pre-shared key"}},

    %% A: fuin creates the group, ts-mls joins.
    {key_package, BobKp} = message(Dir, "a1_bob_kp"),
    {AliceKp, AlicePriv} = fuin_key_package:new(
        Suite, fuin_suite:key_pair(Suite), ~"alice", Lifetime
    ),
    {ok, A0} = fuin_group:create(Suite, ~"fuin group", AliceKp, AlicePriv, #{now => Now}),
    {ok, #{welcome := Welcome}, Staged} = fuin_group:commit(A0, #{
        proposals => [{add, BobKp}], now => Now
    }),
    ok("ts-mls key package accepted"),
    {ok, A1} = fuin_group:merge(Staged),
    put_file(Dir, "a2_welcome", fuin_encode:message(Welcome)),
    put_file(Dir, "a2_auth", fuin_group:authenticator(A1)),
    A2 = say(Dir, A1, "a2_msg", ~"hello from fuin"),
    A3 = read(Dir, A2, "a3_msg", 1, ~"hello from ts-mls"),
    A4 = apply_commit(Dir, A3, "a3_commit", 1, #{}),
    same(fuin_group:authenticator(A4), get_file(Dir, "a3_auth"), "A epoch 2 authenticator, ts-mls's commit"),
    A5 = read(Dir, A4, "a3_msg2", 1, ~"second from ts-mls"),
    {A6, undefined} = commit(Dir, A5, "a4", #{wire => public_message}),
    A7 = say(Dir, A6, "a4_msg", ~"third from fuin"),
    A8 = apply_commit(Dir, A7, "a5_commit", 1, #{}),
    same(fuin_group:authenticator(A8), get_file(Dir, "a5_auth"), "A epoch 4 authenticator, ts-mls added carol"),
    A9 = read(Dir, A8, "a5_msg", 2, ~"hello from carol"),
    {A10, undefined} = commit(Dir, A9, "a6", #{proposals => [{remove, 2}]}),
    A11 = say(Dir, A10, "a6_msg", ~"after carol"),
    {ok, Proposal, A12} = fuin_group:propose(A11, update, #{}),
    put_file(Dir, "a7_proposal", fuin_encode:message(Proposal)),
    A13 = apply_commit(Dir, A12, "a7_commit", 1, #{}),
    same(fuin_group:authenticator(A13), get_file(Dir, "a7_auth"), "A epoch 6 authenticator, ts-mls committed fuin's update"),
    A14 = say(Dir, A13, "a7_msg", ~"with a new leaf key"),
    {A15, undefined} = commit(Dir, A14, "a8", Psks#{proposals => [{psk, ~"shared"}]}),
    _ = say(Dir, A15, "a8_msg", ~"after the psk"),

    %% B: ts-mls creates the group, fuin joins.
    {FuinKp, FuinPriv} = fuin_key_package:new(
        Suite, fuin_suite:key_pair(Suite), ~"fuin", Lifetime
    ),
    put_file(Dir, "b1_fuin_kp", fuin_encode:message({key_package, FuinKp})),
    {welcome, Theirs} = message(Dir, "b2_welcome"),
    B0 =
        case fuin_group:join(Theirs, FuinKp, FuinPriv, #{}) of
            {ok, Joined} -> Joined;
            Other -> error({join, Other})
        end,
    same(fuin_group:authenticator(B0), get_file(Dir, "b2_auth"), "B epoch 1 authenticator, joined from ts-mls's Welcome"),
    B1 = read(Dir, B0, "b2_msg", 0, ~"welcome to ts-mls"),
    B2 = say(Dir, B1, "b3_msg", ~"thanks from fuin"),
    {B3, undefined} = commit(Dir, B2, "b3", #{}),
    B4 = say(Dir, B3, "b3_msg2", ~"fuin in epoch two"),
    B5 = apply_commit(Dir, B4, "b4_commit", 0, #{}),
    same(fuin_group:authenticator(B5), get_file(Dir, "b4_auth"), "B epoch 3 authenticator, ts-mls's commit as PublicMessage"),
    _ = read(Dir, B5, "b4_msg", 0, ~"last from ts-mls"),
    ok.
