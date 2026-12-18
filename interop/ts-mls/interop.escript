#!/usr/bin/env escript
-mode(compile).
-compile([warnings_as_errors]).

-include_lib("public_key/include/public_key.hrl").

main([Id, Dir]) ->
    try
        run(list_to_integer(Id), Dir),
        put_file(Dir, "erl_done", ~""),
        io:format("fuin ok: done~n")
    catch
        Class:Reason:Stack ->
            put_file(Dir, "erl_failed", ~""),
            io:format("fuin FAILED: ~p:~p~n~p~n", [Class, shape(Reason), [frame(F) || F <- Stack]]),
            halt(1)
    end.

%% A failed match on a group would print its keys.
shape({Kind, Value}) when Kind =:= badmatch; Kind =:= case_clause; Kind =:= try_clause ->
    {Kind, tags(Value)};
shape(Reason) ->
    Reason.

tags(Value) when is_tuple(Value) -> [E || E <- tuple_to_list(Value), is_atom(E)];
tags(Value) when is_atom(Value) -> Value;
tags(_) -> other.

frame({Module, Function, Args, Where}) when is_list(Args) ->
    {Module, Function, length(Args), Where};
frame(Frame) ->
    Frame.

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
            case filelib:is_regular(filename:join(Dir, "ts_failed")) of
                true ->
                    error({other_side_failed, Name});
                false ->
                    timer:sleep(50),
                    get_file(Dir, Name, Left - 1)
            end
    end.

message(Dir, Name) ->
    case fuin_decode:message(get_file(Dir, Name)) of
        {ok, Message} -> Message;
        Other -> error({undecodable, Name, Other})
    end.

ok(What) -> io:format("fuin ok: ~s~n", [What]).

same(A, A, What) -> ok(What);
same(A, B, What) -> error({differs, What, binary:encode_hex(A), binary:encode_hex(B)}).

at(Group, Epoch) ->
    case fuin_group:epoch(Group) of
        Epoch -> Group;
        Other -> error({epoch, Other, Epoch})
    end.

leaf_key(Group) ->
    {_, #{encryption_key := Key}} = lists:keyfind(
        fuin_group:me(Group), 1, fuin_group:members(Group)
    ),
    Key.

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

taken(Dir, Group, Name, Wire, Sender, Opts) ->
    case message(Dir, Name) of
        {Wire, _} = Message ->
            case fuin_group:handle(Group, Message, Opts) of
                {ok, {commit, Sender}, Next} ->
                    ok(["accepted ", Name, " as ", atom_to_list(Wire)]),
                    Next;
                Other ->
                    error({commit, Name, element(1, Other), element(2, Other)})
            end;
        {Other, _} ->
            error({wire_format, Name, Other, Wire})
    end.

commit(Dir, Group, Name, Opts) ->
    case fuin_group:commit(Group, Opts) of
        {ok, #{commit := Commit, welcome := undefined}, Sent} ->
            put_file(Dir, Name ++ "_commit", fuin_encode:message(Commit)),
            {ok, Next} = fuin_group:merge(Sent),
            put_file(Dir, Name ++ "_auth", fuin_group:authenticator(Next)),
            Next;
        Other ->
            error({commit, Name, element(1, Other)})
    end.

refused(Dir, Group, Now, Id) when Id =:= 2; Id =:= 5; Id =:= 7 ->
    {key_package, Compressed} = message(Dir, "a0_compressed_kp"),
    #{leaf_node := #{signature_key := <<Form, _/binary>>}} = Compressed,
    true = Form =:= 2 orelse Form =:= 3,
    case fuin_group:commit(Group, #{proposals => [{add, Compressed}], now => Now}) of
        {error, signature_key} -> ok("key package with a compressed signature key refused");
        Other -> error({compressed_key, element(1, Other)})
    end;
refused(_, _, _, _) ->
    ok.

run(Id, Dir) ->
    {ok, Suite} = fuin_suite:find(Id),
    Now = erlang:system_time(second),
    Lifetime = {Now - 3600, Now + 30 * 86400},
    Timed = #{now => Now},
    Psks = #{psks => #{~"shared" => ~"a pre-shared key"}},

    {AliceKp, AlicePriv} = fuin_key_package:new(
        Suite, fuin_suite:key_pair(Suite), ~"alice", Lifetime
    ),
    {ok, A0} = fuin_group:create(Suite, ~"fuin group", AliceKp, AlicePriv, Timed),
    refused(Dir, A0, Now, Id),
    {key_package, BobKp} = message(Dir, "a1_bob_kp"),
    A1 =
        case fuin_group:commit(A0, Timed#{proposals => [{add, BobKp}]}) of
            {ok, #{welcome := Welcome}, Sent} when Welcome =/= undefined ->
                ok("ts-mls key package accepted"),
                put_file(Dir, "a2_welcome", fuin_encode:message(Welcome)),
                {ok, Added} = fuin_group:merge(Sent),
                put_file(Dir, "a2_auth", fuin_group:authenticator(Added)),
                at(Added, 1);
            Refused ->
                error({add, element(1, Refused), element(2, Refused)})
        end,
    A2 = say(Dir, A1, "a2_msg", ~"hello from fuin"),
    A3 = read(Dir, A2, "a3_msg", 1, ~"hello from ts-mls"),
    A4 = at(taken(Dir, A3, "a3_commit", private_message, 1, Timed), 2),
    same(fuin_group:authenticator(A4), get_file(Dir, "a3_auth"), "A epoch 2, ts-mls's commit"),
    A5 = read(Dir, A4, "a3_msg2", 1, ~"second from ts-mls"),
    A6 = at(commit(Dir, A5, "a4", #{wire => public_message}), 3),
    A7 = say(Dir, A6, "a4_msg", ~"third from fuin"),
    A8 = at(taken(Dir, A7, "a5_commit", private_message, 1, Timed), 4),
    same(fuin_group:authenticator(A8), get_file(Dir, "a5_auth"), "A epoch 4, ts-mls added carol"),
    A9 = read(Dir, A8, "a5_msg", 2, ~"hello from carol"),
    A10 = at(commit(Dir, A9, "a6", #{proposals => [{remove, 2}]}), 5),
    A11 = say(Dir, A10, "a6_msg", ~"after carol"),
    {ok, Proposal, A12} = fuin_group:propose(A11, update, #{}),
    put_file(Dir, "a7_proposal", fuin_encode:message(Proposal)),
    A13 = at(taken(Dir, A12, "a7_commit", private_message, 1, Timed), 6),
    same(
        fuin_group:authenticator(A13),
        get_file(Dir, "a7_auth"),
        "A epoch 6, ts-mls committed fuin's update"
    ),
    case leaf_key(A13) =/= leaf_key(A11) of
        true -> ok("fuin's leaf key changed with ts-mls's commit");
        false -> error(update_not_committed)
    end,
    A14 = say(Dir, A13, "a7_msg", ~"with a new leaf key"),
    A15 = at(commit(Dir, A14, "a8", Psks#{proposals => [{psk, ~"shared"}]}), 7),
    _ = say(Dir, A15, "a8_msg", ~"after the psk"),

    {FuinKp, FuinPriv} = fuin_key_package:new(
        Suite, fuin_suite:key_pair(Suite), ~"fuin", Lifetime
    ),
    put_file(Dir, "b1_fuin_kp", fuin_encode:message({key_package, FuinKp})),
    {welcome, Theirs} = message(Dir, "b2_welcome"),
    B0 =
        case fuin_group:join(Theirs, FuinKp, FuinPriv, #{}) of
            {ok, Joined} -> at(Joined, 1);
            {error, Reason} -> error({join, Reason})
        end,
    same(
        fuin_group:authenticator(B0),
        get_file(Dir, "b2_auth"),
        "B epoch 1, joined from ts-mls's Welcome"
    ),
    B1 = read(Dir, B0, "b2_msg", 0, ~"welcome to ts-mls"),
    B2 = say(Dir, B1, "b3_msg", ~"thanks from fuin"),
    B3 = at(commit(Dir, B2, "b3", #{}), 2),
    B4 = say(Dir, B3, "b3_msg2", ~"fuin in epoch two"),
    B5 = at(taken(Dir, B4, "b4_commit", public_message, 0, Timed), 3),
    same(fuin_group:authenticator(B5), get_file(Dir, "b4_auth"), "B epoch 3, ts-mls's commit"),
    _ = read(Dir, B5, "b4_msg", 0, ~"last from ts-mls"),
    certified(Suite, Dir, Lifetime, Timed).

%% The same with X.509 credentials. One root signs a certificate for the key
%% of each member, and a credential is that certificate and the root. fuin
%% opens no certificate, so what a caller is to do is done here: the chain is
%% checked against the root, and the key of the first certificate is the
%% signature key of the leaf. ts-mls is handed its keys, since it makes no
%% certificates.
certified(#{sig := Sig} = Suite, Dir, Lifetime, Timed) ->
    Curve = curve(Sig),
    #{cert := Root} =
        Authority = public_key:pkix_test_root_cert("fuin interop root", [
            {key, {namedCurve, Curve}}
        ]),
    put_file(Dir, "c0_root", Root),
    handed(Dir, "frank", issued(Authority, Curve)),
    handed(Dir, "heidi", issued(Authority, Curve)),
    Listing = #{credentials => [basic, x509]},

    {ErinCert, ErinPair} = issued(Authority, Curve),
    put_file(Dir, "c0_erin_cert", ErinCert),
    {ErinKp, ErinPriv} = fuin_key_package:new(
        Suite, ErinPair, {x509, [ErinCert, Root]}, Lifetime, Listing
    ),
    {ok, C0} = fuin_group:create(Suite, ~"fuin x509 group", ErinKp, ErinPriv, Timed),
    {key_package, #{leaf_node := FrankLeaf} = FrankKp} = message(Dir, "c1_frank_kp"),
    {key_package, GraceKp} = message(Dir, "c1_grace_kp"),
    {key_package, NarrowKp} = message(Dir, "c1_narrow_kp"),
    vetted(Root, FrankLeaf, "frank's key package"),
    case fuin_group:commit(C0, Timed#{proposals => [{add, NarrowKp}]}) of
        {error, credential} -> ok("key package that does not list x509 refused");
        Narrow -> error({narrow, element(1, Narrow)})
    end,
    C1 =
        case fuin_group:commit(C0, Timed#{proposals => [{add, FrankKp}, {add, GraceKp}]}) of
            {ok, #{welcome := Welcome}, Sent} when Welcome =/= undefined ->
                put_file(Dir, "c2_welcome", fuin_encode:message(Welcome)),
                {ok, Added} = fuin_group:merge(Sent),
                put_file(Dir, "c2_auth", fuin_group:authenticator(Added)),
                swept(Root, Added, [x509, x509, basic], "C epoch 1"),
                at(Added, 1);
            Refused ->
                error({add, element(1, Refused), element(2, Refused)})
        end,
    C2 = say(Dir, C1, "c2_msg", ~"hello from erin"),
    C3 = read(Dir, C2, "c3_msg", 1, ~"hello from frank"),
    C4 = at(taken(Dir, C3, "c3_commit", private_message, 1, Timed), 2),
    same(fuin_group:authenticator(C4), get_file(Dir, "c3_auth"), "C epoch 2, frank's commit"),
    swept(Root, C4, [x509, x509, basic], "C epoch 2"),
    C5 = at(commit(Dir, C4, "c4", #{proposals => [{remove, 2}]}), 3),
    swept(Root, C5, [x509, x509], "C epoch 3"),
    _ = say(Dir, C5, "c4_msg", ~"after grace"),

    {IvanCert, IvanPair} = issued(Authority, Curve),
    {IvanKp, IvanPriv} = fuin_key_package:new(
        Suite, IvanPair, {x509, [IvanCert, Root]}, Lifetime, Listing
    ),
    put_file(Dir, "c5_ivan_kp", fuin_encode:message({key_package, IvanKp})),
    {welcome, Theirs} = message(Dir, "c6_welcome"),
    D0 =
        case fuin_group:join(Theirs, IvanKp, IvanPriv, #{}) of
            {ok, Joined} -> at(Joined, 1);
            {error, Reason} -> error({join, Reason})
        end,
    same(
        fuin_group:authenticator(D0),
        get_file(Dir, "c6_auth"),
        "D epoch 1, joined from heidi's Welcome"
    ),
    swept(Root, D0, [x509, x509], "D epoch 1"),
    D1 = read(Dir, D0, "c6_msg", 0, ~"welcome from heidi"),
    D2 = say(Dir, D1, "c7_msg", ~"thanks from ivan"),
    D3 = at(commit(Dir, D2, "c7", #{}), 2),
    swept(Root, D3, [x509, x509], "D epoch 2"),
    D4 = at(taken(Dir, D3, "c8_commit", public_message, 0, Timed), 3),
    same(fuin_group:authenticator(D4), get_file(Dir, "c8_auth"), "D epoch 3, heidi's commit"),
    swept(Root, D4, [x509, x509], "D epoch 3"),
    _ = read(Dir, D4, "c8_msg", 0, ~"last from heidi"),
    ok.

curve(ed25519) -> ed25519;
curve(ed448) -> ed448;
curve(p256) -> secp256r1;
curve(p384) -> secp384r1;
curve(p521) -> secp521r1.

issued(Authority, Curve) ->
    Made = public_key:pkix_test_data(#{root => Authority, peer => [{key, {namedCurve, Curve}}]}),
    {cert, Cert} = lists:keyfind(cert, 1, Made),
    {key, {Type, Der}} = lists:keyfind(key, 1, Made),
    #'ECPrivateKey'{privateKey = Private, publicKey = Public} = public_key:der_decode(Type, Der),
    {Cert, {Public, Private}}.

handed(Dir, Name, {Cert, {Public, Private}}) ->
    put_file(Dir, "c0_" ++ Name ++ "_cert", Cert),
    put_file(Dir, "c0_" ++ Name ++ "_pub", Public),
    put_file(Dir, "c0_" ++ Name ++ "_key", Private).

%% The members hold the kinds of credential given, leaf by leaf, and every
%% X.509 one passes. A leaf changes with a commit, so this is asked again in
%% every epoch.
swept(Root, Group, Kinds, What) ->
    Members = fuin_group:members(Group),
    case [Kind || {_, #{credential := {Kind, _}}} <- Members] of
        Kinds -> ok;
        Other -> error({members, What, Other})
    end,
    _ = [
        vetted(Root, Leaf, [What, ", leaf ", integer_to_list(Index)])
     || {Index, #{credential := {x509, _}} = Leaf} <- Members
    ],
    ok.

%% The root is made here, for the signature scheme of the suite. A key of
%% another scheme with the same bytes is not the key of the leaf.
vetted(Root, #{credential := {x509, [First, Root]}, signature_key := Key}, Whose) ->
    case public_key:pkix_path_validation(Root, [First], []) of
        {ok, _} -> ok;
        {error, {bad_cert, Why}} -> error({credential, lists:flatten(Whose), Why})
    end,
    case {subject_key(First), subject_key(Root)} of
        {{ok, Algorithm, Key}, {ok, Algorithm, _}} ->
            ok(["X.509 credential checked against the root: ", Whose]);
        _ ->
            error({credential, lists:flatten(Whose), other_key})
    end;
vetted(_, #{credential := Credential}, Whose) ->
    error({credential, lists:flatten(Whose), element(1, Credential)}).

%% As in the README of the library, with the algorithm of the key beside it.
subject_key(Der) ->
    try public_key:pkix_decode_cert(Der, otp) of
        #'OTPCertificate'{
            tbsCertificate = #'OTPTBSCertificate'{
                subjectPublicKeyInfo = #'OTPSubjectPublicKeyInfo'{
                    algorithm = Algorithm,
                    subjectPublicKey = #'ECPoint'{point = Point}
                }
            }
        } ->
            {ok, Algorithm, Point};
        _ ->
            error
    catch
        error:_ -> error
    end.
