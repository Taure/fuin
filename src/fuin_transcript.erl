-module(fuin_transcript).
-moduledoc """
The two running hashes over a group's Commits, RFC 9420 section 8.2.

The confirmed hash covers every Commit up to and including the signature of
the latest one. The interim hash adds that Commit's confirmation tag.
""".

-export([confirmed/3, interim/3]).

-doc """
`Input` is the encoded ConfirmedTranscriptHashInput: the wire format, the
framed content and the signature of the Commit.
""".
-spec confirmed(fuin_suite:t(), binary(), binary()) -> binary().
confirmed(Suite, Interim, Input) ->
    fuin_suite:hash(Suite, <<Interim/binary, Input/binary>>).

-spec interim(fuin_suite:t(), binary(), binary()) -> binary().
interim(Suite, Confirmed, ConfirmationTag) ->
    fuin_suite:hash(Suite, <<Confirmed/binary, (fuin_codec:encode_vec(ConfirmationTag))/binary>>).
