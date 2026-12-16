# Fastest Log Secret Redactor

[![make.fun](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)
[![rank](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/aam110/makefun-log-redactor-20261217/rank.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)
[![reward](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/aam110/makefun-log-redactor-20261217/reward.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)

Bounty: https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f

Replaces API keys, email addresses and card numbers in a log with
`[KEY]`, `[EMAIL]` and `[CARD]`, in that order, byte-for-byte as the
brief's three JavaScript regexes do, leaving every other byte unchanged.

Approach: the program works on the latin1 view of the input bytes (one
byte is one char; every character the patterns name is ASCII and bytes
>= 128 are non-word, exactly as `\b` without the `u` flag reads them).
The key and email passes are anchored scans — `indexOf('k_')` and
`indexOf('@')` — that reproduce the regexes' leftmost, greedy and
backtracking semantics directly, including keys inside words, email
domains giving back characters, and `[KEY]` replacements blocking an
email around them. Both interval lists are merged into one rebuilt
string, then the card pass runs as a single flat, unrolled regex
replace on it, so the brackets take part in card word boundaries.
