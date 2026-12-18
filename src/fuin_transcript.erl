-module(fuin_transcript).
-moduledoc """
The two running hashes over a group's Commits, RFC 9420 section 8.2.

The confirmed hash covers every Commit up to and including the signature of
the latest one. The interim hash adds that Commit's confirmation tag.
""".

-export([confirmed/3, interim/3]).

-doc "Fails with `badarg` for content that is not a commit.".
-spec confirmed(fuin_suite:t(), binary(), fuin_wire:authenticated_content()) -> binary().
confirmed(Suite, Interim, Commit) ->
    fuin_suite:hash(Suite, <<Interim/binary, (fuin_encode:transcript_input(Commit))/binary>>).

-doc "The interim transcript hash: the confirmed one and the confirmation tag of its commit.".
-spec interim(fuin_suite:t(), binary(), binary()) -> binary().
interim(Suite, Confirmed, ConfirmationTag) ->
    fuin_suite:hash(Suite, <<Confirmed/binary, (fuin_codec:encode_vec(ConfirmationTag))/binary>>).
