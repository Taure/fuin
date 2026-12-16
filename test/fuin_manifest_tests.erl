-module(fuin_manifest_tests).

-include_lib("eunit/include/eunit.hrl").

load_test_() ->
    [
        {Name, ?_assertEqual(Count, length(fuin_vectors:load(Name)))}
     || {Name, Count} <- counts()
    ].

missing_test() ->
    ?assertError({no_vectors, _, enoent, _}, fuin_vectors:load("no-such-file")).

counts() ->
    [
        {"crypto-basics", 7},
        {"deserialization", 14},
        {"key-schedule", 7},
        {"message-protection", 7},
        {"messages", 300},
        {"passive-client-handling-commit", 91},
        {"passive-client-random", 1},
        {"passive-client-welcome", 56},
        {"psk_secret", 77},
        {"secret-tree", 21},
        {"transcript-hashes", 7},
        {"tree-math", 10},
        {"tree-operations", 5},
        {"tree-validation", 98},
        {"treekem", 77},
        {"welcome", 7}
    ].
