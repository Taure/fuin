-module(fuin_transcript_tests).

-include_lib("eunit/include/eunit.hrl").

vector_test_() ->
    [
        {integer_to_list(fuin_vectors:int(V, ~"cipher_suite")), ?_test(hashes(V))}
     || V <- fuin_vectors:load("transcript-hashes")
    ].

hashes(V) ->
    Suite = fuin_vectors:suite(V),
    Content = fuin_vectors:hex(V, ~"authenticated_content"),
    %% The confirmation tag is the last field of an AuthenticatedContent that
    %% carries a Commit.
    TagSize = fuin_suite:nh(Suite),
    HeaderSize = byte_size(fuin_codec:encode_varint(TagSize)),
    InputSize = byte_size(Content) - TagSize - HeaderSize,
    <<Input:InputSize/binary, Header:HeaderSize/binary, Tag/binary>> = Content,
    ?assertEqual(fuin_codec:encode_varint(TagSize), Header),
    Confirmed = fuin_transcript:confirmed(
        Suite, fuin_vectors:hex(V, ~"interim_transcript_hash_before"), Input
    ),
    ?assertEqual(fuin_vectors:hex(V, ~"confirmed_transcript_hash_after"), Confirmed),
    ?assertEqual(
        fuin_vectors:hex(V, ~"interim_transcript_hash_after"),
        fuin_transcript:interim(Suite, Confirmed, Tag)
    ),
    ?assertEqual(
        Tag,
        fuin_key_schedule:confirmation_tag(
            Suite, fuin_vectors:hex(V, ~"confirmation_key"), Confirmed
        )
    ).
