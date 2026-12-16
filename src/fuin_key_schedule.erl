-module(fuin_key_schedule).
-moduledoc """
The key schedule of RFC 9420 section 8.

An epoch starts from the previous epoch's init secret, this epoch's commit
secret, the PSK secret and the encoded GroupContext, and ends with the secrets
in `t:epoch/0`.

`KDF.Extract` is HMAC with the salt as the key, so the extractions here go
through `fuin_suite:mac/3`.
""".

-export([
    joiner/4,
    welcome/3,
    epoch/4,
    psk_secret/2,
    exporter/5,
    external_key_pair/2,
    confirmation_tag/3,
    sender_data/3
]).

-export_type([epoch/0]).

-type epoch() :: #{
    init := binary(),
    sender_data := binary(),
    encryption := binary(),
    exporter := binary(),
    external := binary(),
    confirmation := binary(),
    membership := binary(),
    resumption := binary(),
    authentication := binary()
}.

-spec joiner(fuin_suite:t(), binary(), binary(), binary()) -> binary().
joiner(Suite, Init, Commit, GroupContext) ->
    Extracted = fuin_suite:mac(Suite, Init, Commit),
    fuin_crypto:expand_with_label(Suite, Extracted, ~"joiner", GroupContext, fuin_suite:nh(Suite)).

-spec welcome(fuin_suite:t(), binary(), binary()) -> binary().
welcome(Suite, Joiner, Psk) ->
    fuin_crypto:derive_secret(Suite, member(Suite, Joiner, Psk), ~"welcome").

-spec epoch(fuin_suite:t(), binary(), binary(), binary()) -> epoch().
epoch(Suite, Joiner, Psk, GroupContext) ->
    Member = member(Suite, Joiner, Psk),
    Epoch = fuin_crypto:expand_with_label(
        Suite, Member, ~"epoch", GroupContext, fuin_suite:nh(Suite)
    ),
    #{
        init => fuin_crypto:derive_secret(Suite, Epoch, ~"init"),
        sender_data => fuin_crypto:derive_secret(Suite, Epoch, ~"sender data"),
        encryption => fuin_crypto:derive_secret(Suite, Epoch, ~"encryption"),
        exporter => fuin_crypto:derive_secret(Suite, Epoch, ~"exporter"),
        external => fuin_crypto:derive_secret(Suite, Epoch, ~"external"),
        confirmation => fuin_crypto:derive_secret(Suite, Epoch, ~"confirm"),
        membership => fuin_crypto:derive_secret(Suite, Epoch, ~"membership"),
        resumption => fuin_crypto:derive_secret(Suite, Epoch, ~"resumption"),
        authentication => fuin_crypto:derive_secret(Suite, Epoch, ~"authentication")
    }.

member(Suite, Joiner, Psk) ->
    fuin_suite:mac(Suite, Joiner, Psk).

-doc """
Chains the PSKs of one Commit into the PSK secret, section 8.4. Each element
is an encoded PreSharedKeyID with its key, in the order the Commit lists them.
No PSKs gives the all-zero secret.
""".
-spec psk_secret(fuin_suite:t(), [{Id :: binary(), Psk :: binary()}]) -> binary().
psk_secret(Suite, Psks) ->
    Count = length(Psks),
    true = Count < 16#10000,
    Zero = binary:copy(<<0>>, fuin_suite:nh(Suite)),
    chain(Suite, lists:enumerate(0, Psks), Count, Zero, Zero).

chain(_, [], _, _, Secret) ->
    Secret;
chain(Suite, [{Index, {Id, Psk}} | Rest], Count, Zero, Secret) when is_binary(Id) ->
    Extracted = fuin_suite:mac(Suite, Zero, Psk),
    Input = fuin_crypto:expand_with_label(
        Suite, Extracted, ~"derived psk", <<Id/binary, Index:16, Count:16>>, fuin_suite:nh(Suite)
    ),
    chain(Suite, Rest, Count, Zero, fuin_suite:mac(Suite, Input, Secret));
chain(_, _, _, _, _) ->
    error(badarg).

-spec exporter(fuin_suite:t(), binary(), binary(), binary(), non_neg_integer()) -> binary().
exporter(Suite, Exporter, Label, Context, Length) ->
    Derived = fuin_crypto:derive_secret(Suite, Exporter, Label),
    fuin_crypto:expand_with_label(
        Suite, Derived, ~"exported", fuin_suite:hash(Suite, Context), Length
    ).

-spec external_key_pair(fuin_suite:t(), binary()) -> fuin_hpke:key_pair().
external_key_pair(Suite, External) ->
    fuin_hpke:derive_key_pair(Suite, External).

-spec confirmation_tag(fuin_suite:t(), binary(), binary()) -> binary().
confirmation_tag(Suite, ConfirmationKey, ConfirmedTranscriptHash) ->
    fuin_suite:mac(Suite, ConfirmationKey, ConfirmedTranscriptHash).

-doc """
The key and nonce that protect the sender data of a PrivateMessage, section
6.3.2. They depend on the first `KDF.Nh` bytes of the content ciphertext.
""".
-spec sender_data(fuin_suite:t(), binary(), binary()) -> {Key :: binary(), Nonce :: binary()}.
sender_data(Suite, SenderData, Ciphertext) ->
    Sample = binary:part(Ciphertext, 0, min(byte_size(Ciphertext), fuin_suite:nh(Suite))),
    {
        fuin_crypto:expand_with_label(Suite, SenderData, ~"key", Sample, fuin_suite:nk(Suite)),
        fuin_crypto:expand_with_label(Suite, SenderData, ~"nonce", Sample, fuin_suite:nn(Suite))
    }.
