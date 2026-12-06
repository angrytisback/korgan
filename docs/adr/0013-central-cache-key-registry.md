# ADR 0013 — One registry for token-store keys

Status: **Accepted, implemented**

## Context
The application stores revocation markers, one-time tickets, replay guards and challenges in the
`TokenStore` (Redis) under string keys. Before this change those keys were assembled with
`format!` literals at 28 call sites in 15 files, and some were built in several places:

| Key | Copies |
|---|---|
| `blacklist:session:<sid>` | 5 (extractor, two use cases, token utils with a hand-rolled byte buffer using the magic numbers 18 and 54, tests) |
| `totp_used:<user>:<code>` | 3 |
| `mfa_ticket:<hash>` | 3 |
| `reset_*` family | 7 |
| `ws:ticket:<ticket>` | 4 (two port defaults, two Redis adapter methods, each with its own prefix check) |

A typo or a changed prefix in one copy does not fail to compile or to test in isolation, but silently
disables a control: if the writer and the reader of `blacklist:session:` disagree, revoked sessions
stay valid.

## Decision
`src/ports/cache_keys.rs` owns every key. Each key has exactly one constructor
(`session_blacklist`, `ws_ticket`, `mfa_ticket`, `totp_replay`, `password_reset*`, `email_verification`,
`passkey_*_challenge`). The allocation-free blacklist path derives its buffer sizes from
`SESSION_BLACKLIST_PREFIX` and `SESSION_BLACKLIST_KEY_LEN` instead of literals. A unit test pins the
exact wire format of every key, so any change is a deliberate, reviewed edit.

The registry lives in `ports` (the lowest layer both the application and the adapters already depend
on), so hexagonal boundaries are unchanged.

## Alternatives considered
- **Typed key newtypes (`SessionBlacklistKey`, …) accepted by `TokenStore`.** Stronger, but changes the
  `TokenStore` trait and every implementation and test double for a gain the registry already delivers.
  Revisit if keys start being built from untrusted input.
- **Leave the literals.** Cheapest, and the status quo that allowed four spellings of one key.

## Consequences
- (+) One place to read the whole Redis key space; the format is test-pinned.
- (+) No data migration: the strings are byte-identical to the previous ones.
- (−) A new key must be added to the registry (and its test) rather than written inline.
