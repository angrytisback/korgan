# Glossary

Terms used in Korgan's documentation and code.

| Term | Meaning |
|---|---|
| Access token | Signed JWT that proves a login for a few minutes. Any service can check it with the public keys |
| ADR | Architecture decision record: a short text about one decision and its reasons, in [`docs/adr`](adr/README.md) |
| Adapter | Code that connects the application to something outside, such as HTTP, PostgreSQL or a mail server |
| AEAD | Encryption that also detects changes to the data. Korgan uses AES-256-GCM |
| `amr` | Claim in the access token that lists how the user logged in: `pwd`, `mfa`, `passkey`, `oauth` |
| Argon2id | Password hash that is slow and needs much memory on purpose, so that guessing is expensive |
| Audit chain | The audit log, in which every entry contains the hash of the one before. A later change breaks the chain |
| Audit outbox | Table that takes audit entries first. A worker moves them into the chain |
| `auth_time` | Claim with the time of the login. Refreshing does not change it |
| Backup code | One of ten codes that replace the authenticator app once each |
| Blacklist | List of revoked sessions in Redis. Every request is checked against it |
| Family | All sessions that follow from one login by refreshing |
| Gateway secret | Shared secret with which a realtime gateway identifies itself when it checks a ticket |
| Hexagonal architecture | Design in which the core rules know only traits, not the technology behind them |
| HIBP | Have I Been Pwned, a service that knows passwords from data breaches |
| JWKS | List of the public keys, at `/.well-known/jwks.json` |
| `kid` | Name of the key that signed a token |
| Lock | Temporary refusal of logins after too many wrong passwords |
| MFA | Login with a second factor. In Korgan this is an authenticator app or a backup code |
| MFA ticket | Proof that the first factor was correct, valid for five minutes |
| Passkey | Key pair in a device or password manager that replaces the password. The standard is called WebAuthn |
| PKCE | Protection of provider sign-in against stolen authorisation codes |
| Port | Trait that describes what the application needs, for example a user repository |
| Problem document | Error format of the API, defined in RFC 9457 |
| Refresh token | Random string that is exchanged once for a new pair of tokens |
| Relying party ID (`rp_id`) | Domain that passkeys belong to |
| Reuse detection | Reaction to a refresh token that was already replaced: the whole family is revoked |
| Session | Record of a login on one device, `sid` in the token |
| Shielded task | Work that finishes even if the client disconnects |
| Step-up | Requirement of a login within the last 15 minutes, with the second factor if there is one |
| TOTP | Six-digit code that changes every 30 seconds, shown by an authenticator app |
| Unit of work | Several database changes that are stored together or not at all |
| WebSocket ticket | One-time code valid for 15 seconds, for opening a realtime connection |
