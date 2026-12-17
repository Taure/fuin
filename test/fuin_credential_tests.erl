-module(fuin_credential_tests).

-include_lib("eunit/include/eunit.hrl").
-include_lib("public_key/include/public_key.hrl").

%% What a caller does for an X.509 credential, section 5.3: the key of the
%% first certificate is the signature key of the leaf. The library opens no
%% certificate, so this is the caller's code, with OTP's public_key.
%% `subject_key/1` is the code the README shows.
bound_test_() ->
    [
        {atom_to_list(Curve), ?_test(bound(Id, Curve))}
     || {Id, Curve} <- [
            {1, ed25519}, {2, secp256r1}, {4, ed448}, {5, secp521r1}, {7, secp384r1}
        ]
    ].

bound(Id, Curve) ->
    {ok, Suite} = fuin_suite:find(Id),
    #{cert := Der, key := #'ECPrivateKey'{privateKey = Private, publicKey = Public}} =
        public_key:pkix_test_root_cert("fuin", [{key, {namedCurve, Curve}}]),
    {KeyPackage, _} = fuin_key_package:new(
        Suite, {Public, Private}, {x509, [Der]}, {0, 1 bsl 40}, #{}
    ),
    ?assertEqual(ok, fuin_key_package:check(Suite, KeyPackage, fuin_leaf_node:no_rules())),
    #{leaf_node := #{credential := {x509, [First | _]}, signature_key := SignatureKey}} =
        KeyPackage,
    ?assertEqual({ok, SignatureKey}, subject_key(First)),
    {Stolen, _} = fuin_key_package:new(
        Suite, fuin_suite:key_pair(Suite), {x509, [Der]}, {0, 1 bsl 40}, #{}
    ),
    ?assertEqual(ok, fuin_key_package:check(Suite, Stolen, fuin_leaf_node:no_rules())),
    #{leaf_node := #{signature_key := Another}} = Stolen,
    ?assertNotEqual({ok, Another}, subject_key(Der)).

%% A certificate is whatever bytes a member brings.
unread_test() ->
    #{cert := Rsa} = public_key:pkix_test_root_cert("fuin", [{key, {rsa, 2048, 65537}}]),
    ?assertEqual(error, subject_key(Rsa)),
    ?assertEqual(error, subject_key(~"not a certificate")),
    ?assertEqual(error, subject_key(<<>>)).

subject_key(Der) ->
    try public_key:pkix_decode_cert(Der, otp) of
        #'OTPCertificate'{
            tbsCertificate = #'OTPTBSCertificate'{
                subjectPublicKeyInfo = #'OTPSubjectPublicKeyInfo'{
                    subjectPublicKey = #'ECPoint'{point = Point}
                }
            }
        } ->
            {ok, Point};
        _ ->
            error
    catch
        error:_ -> error
    end.
