-module(fuin_transcript_tests).

-include_lib("eunit/include/eunit.hrl").

vector_test_() ->
    [
        {integer_to_list(fuin_vectors:int(V, ~"cipher_suite")), ?_test(hashes(V))}
     || V <- fuin_vectors:load("transcript-hashes")
    ].

hashes(V) ->
    Suite = fuin_vectors:suite(V),
    Bytes = fuin_vectors:hex(V, ~"authenticated_content"),
    {ok, Commit, <<>>} = fuin_decode:authenticated_content(Bytes),
    #{content := #{content := {commit, _}}} = Commit,
    Tag = tag(Commit),
    ?assertEqual(Bytes, fuin_encode:authenticated_content(Commit)),
    Confirmed = fuin_transcript:confirmed(
        Suite, fuin_vectors:hex(V, ~"interim_transcript_hash_before"), Commit
    ),
    ?assertEqual(fuin_vectors:hex(V, ~"confirmed_transcript_hash_after"), Confirmed),
    ?assertEqual(
        fuin_vectors:hex(V, ~"interim_transcript_hash_after"),
        fuin_transcript:interim(Suite, Confirmed, Tag)
    ),
    ?assert(
        fuin_key_schedule:check_confirmation_tag(
            Suite, fuin_vectors:hex(V, ~"confirmation_key"), Confirmed, Tag
        )
    ).

tag(#{auth := #{confirmation_tag := Tag}}) when is_binary(Tag) -> Tag.

not_a_commit_test() ->
    {ok, Suite} = fuin_suite:find(1),
    Content = #{
        wire_format => public_message,
        content => #{
            group_id => <<>>,
            epoch => 0,
            sender => {member, 0},
            authenticated_data => <<>>,
            content => {proposal, {remove, 1}}
        },
        auth => #{signature => ~"sig", confirmation_tag => undefined}
    },
    ?assertError({badmatch, _}, fuin_transcript:confirmed(Suite, <<>>, Content)).
