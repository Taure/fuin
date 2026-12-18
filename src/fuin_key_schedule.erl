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
    init_to/2,
    init_from/3,
    confirmation_tag/3,
    check_confirmation_tag/4,
    sender_data/3
]).

-export_type([epoch/0]).

-define(EXTERNAL_INIT, ~"MLS 1.0 external init secret").

-doc """
The secrets of one epoch. `encryption` goes to `fuin_secret_tree:new/3` and is
not kept after that. `init` is kept for the next epoch only, and `external`
for this one.
""".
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

-doc """
`Init` is the init secret of the epoch that ends. `GroupContext` is the encoded
context of the epoch that begins.
""".
-spec joiner(fuin_suite:t(), binary(), binary(), binary()) -> binary().
joiner(Suite, Init, Commit, GroupContext) ->
    Extracted = fuin_suite:mac(Suite, Init, Commit),
    fuin_crypto:expand_with_label(Suite, Extracted, ~"joiner", GroupContext, fuin_suite:nh(Suite)).

-doc "The welcome secret, section 8, from the joiner secret and the PSK secret.".
-spec welcome(fuin_suite:t(), binary(), binary()) -> binary().
welcome(Suite, Joiner, Psk) ->
    fuin_crypto:derive_secret(Suite, member(Suite, Joiner, Psk), ~"welcome").

-doc "`GroupContext` is the encoded context of the epoch that begins.".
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
is a PreSharedKeyID with its key, in the order the Commit lists them.
No PSKs gives the all-zero secret.
""".
-spec psk_secret(fuin_suite:t(), [{fuin_wire:psk_id(), Psk :: binary()}]) -> binary().
psk_secret(Suite, Psks) ->
    Count = count(Psks, 0),
    Zero = binary:copy(<<0>>, fuin_suite:nh(Suite)),
    chain(Suite, lists:enumerate(0, Psks), Count, Zero, Zero).

%% A pair given the wrong way round would put the PSK in the trace of the
%% encoder.
label(Id, Index, Count) ->
    try
        <<(fuin_encode:psk_id(Id))/binary, Index:16, Count:16>>
    catch
        error:_ -> error(badarg)
    end.

%% Not length/1: it fails with the list, and so the PSKs, in the stack trace.
count([], Count) when Count < 16#10000 -> Count;
count([_ | Rest], Count) -> count(Rest, Count + 1);
count(_, _) -> error(badarg).

chain(_, [], _, _, Secret) ->
    Secret;
chain(Suite, [{Index, {Id, Psk}} | Rest], Count, Zero, Secret) ->
    Label = label(Id, Index, Count),
    Extracted = fuin_suite:mac(Suite, Zero, Psk),
    Input = fuin_crypto:expand_with_label(
        Suite, Extracted, ~"derived psk", Label, fuin_suite:nh(Suite)
    ),
    chain(Suite, Rest, Count, Zero, fuin_suite:mac(Suite, Input, Secret));
chain(_, _, _, _, _) ->
    error(badarg).

-doc "MLS-Exporter, section 8.5, from the exporter secret of an epoch.".
-spec exporter(fuin_suite:t(), binary(), binary(), binary(), non_neg_integer()) -> binary().
exporter(Suite, Exporter, Label, Context, Length) ->
    Derived = fuin_crypto:derive_secret(Suite, Exporter, Label),
    fuin_crypto:expand_with_label(
        Suite, Derived, ~"exported", fuin_suite:hash(Suite, Context), Length
    ).

-doc """
The key pair of the external secret, section 8.3. A group publishes the public
half in its GroupInfo.
""".
-spec external_key_pair(fuin_suite:t(), binary()) -> fuin_hpke:key_pair().
external_key_pair(Suite, External) ->
    fuin_hpke:derive_key_pair(Suite, External).

-doc """
An init secret for whoever comes into a group by a commit of its own, section
8.3, and what goes in the ExternalInit proposal so the members come to the
same one. `ExternalPub` is the public key of `external_key_pair/2`, as the
group published it.
""".
-spec init_to(fuin_suite:t(), ExternalPub :: binary()) ->
    {ok, KemOutput :: binary(), Init :: binary()} | {error, invalid_key}.
init_to(Suite, ExternalPub) ->
    try
        fuin_hpke:export_to(Suite, ExternalPub, <<>>, ?EXTERNAL_INIT, fuin_suite:nh(Suite))
    catch
        error:_ -> error(badarg)
    end.

-doc "The init secret an ExternalInit proposal stands for, from the external secret of the epoch.".
-spec init_from(fuin_suite:t(), External :: binary(), KemOutput :: binary()) ->
    {ok, Init :: binary()} | {error, invalid_key}.
init_from(Suite, External, KemOutput) ->
    try
        {_, Private} = external_key_pair(Suite, External),
        fuin_hpke:export_from(
            Suite, KemOutput, Private, <<>>, ?EXTERNAL_INIT, fuin_suite:nh(Suite)
        )
    catch
        error:_ -> error(badarg)
    end.

-doc "The tag to send. A tag that was received goes to `check_confirmation_tag/4`.".
-spec confirmation_tag(fuin_suite:t(), binary(), binary()) -> binary().
confirmation_tag(Suite, ConfirmationKey, ConfirmedTranscriptHash) ->
    fuin_suite:mac(Suite, ConfirmationKey, ConfirmedTranscriptHash).

-doc "Compares in constant time.".
-spec check_confirmation_tag(fuin_suite:t(), binary(), binary(), binary()) -> boolean().
check_confirmation_tag(Suite, ConfirmationKey, ConfirmedTranscriptHash, Tag) ->
    fuin_suite:check_mac(Suite, ConfirmationKey, ConfirmedTranscriptHash, Tag).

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
