# HTTP API reference

All 37 operations of Korgan with their fields and answers. `tests/docs_contract.rs` checks that every operation of the program is on this page. A development instance also serves the machine-readable description at `/openapi.json` and a browser for it at `/docs`; `server.expose_docs` controls both.

For flows that span several calls, see the [user and integration guide](USER_AND_INTEGRATION_GUIDE.md).

## Conventions

- Bodies are JSON in UTF-8 unless stated otherwise. Unknown fields are ignored.
- Times are RFC 3339 in UTC. Identifiers are UUIDs.
- Every answer carries `X-Request-Id`. If you send a UUID in that header, Korgan keeps it.

### Tokens

Send an access token either as `Authorization: Bearer <token>` or in the `__Host-access_token` cookie, never both: a request with both gets `401`.

With `auth.token_delivery_mode = "dual"`, the header `X-Client-Type: web` makes login and refresh set cookies and leave the tokens out of the body. Other clients get the tokens in the body.

### Recent login

Sensitive operations need a login that is at most 15 minutes old. If the account has a second factor or a passkey, that login must have used one. Otherwise the answer is `403` with `AUTH_FORBIDDEN`: let the user log in again and repeat the call. Refreshing a token does not count as a login.

### Origin check

A `POST`, `PUT`, `PATCH` or `DELETE` that carries an authentication cookie or an `Origin` header must come from an origin in `server.cors_allowed_origins`. Otherwise it gets `403`.

### Rate limits

Every client address has one budget for all requests, `rate_limit.global_max_requests`. Some operations have a second, smaller one, named below. Answers show the global budget:

| Header | Meaning |
|---|---|
| `RateLimit-Limit` | Requests allowed per window |
| `RateLimit-Remaining` | Requests left |
| `RateLimit-Reset` | Unix time in seconds at which the window ends |

A client over a budget gets `429` with `Retry-After` in seconds. IPv6 clients are counted per /64 network.

## Errors

Errors are RFC 9457 documents of type `application/problem+json`:

```json
{
  "type": "https://errors.korgan.dev/validation/failed",
  "title": "Validation Failed",
  "status": 422,
  "detail": "One or more fields are invalid. See `errors` for details.",
  "instance": "urn:uuid:01a29ade-7a78-7220-8998-6d417a746ae9",
  "code": "VALIDATION_FAILED",
  "timestamp": "2026-12-21T23:10:01Z",
  "errors": [{ "field": "email", "reason": "invalid e-mail format" }]
}
```

Base decisions on `code`. `instance` contains the request ID, which also appears in the server log. `errors` is present only when single fields were rejected. The `type` addresses are names, not pages.

| `code` | Status | Cause |
|---|---|---|
| `REQUEST_MALFORMED` | 400 | Invalid JSON, or an identifier in the path that is not a UUID |
| `AUTH_INVALID_CREDENTIALS` | 401 | Login refused. Unknown, locked, unconfirmed and banned accounts get the same answer |
| `AUTH_UNAUTHENTICATED` | 401 | No usable access token |
| `AUTH_TOKEN_INVALID` | 401 | Token is unknown, already used, or belongs to a revoked session |
| `AUTH_TOKEN_EXPIRED` | 401 | Token or enrolment has expired |
| `AUTH_TOKEN_REUSE_DETECTED` | 401 | A replaced refresh token was used again; the whole login is revoked |
| `AUTH_FORBIDDEN` | 403 | Role too low, no recent login, origin not allowed, or provider not enabled |
| `RESOURCE_NOT_FOUND` | 404 | No such route or record |
| `METHOD_NOT_ALLOWED` | 405 | The route exists with other methods, listed in `Allow` |
| `REQUEST_TIMEOUT` | 408 | Longer than `server.request_timeout_secs` |
| `RESOURCE_CONFLICT` | 409 | Username taken, state does not allow the change, or a second refresh within 10 seconds |
| `PAYLOAD_TOO_LARGE` | 413 | Body above `server.request_body_limit_bytes` |
| `UNSUPPORTED_MEDIA_TYPE` | 415 | Wrong or missing `Content-Type` |
| `VALIDATION_FAILED` | 422 | A field is missing, has the wrong type or breaks a rule |
| `RATE_LIMIT_EXCEEDED` | 429 | Budget used up; wait for `Retry-After` |
| `INTERNAL_ERROR` | 500 | Unexpected failure; details are only in the server log |
| `SERVICE_UNAVAILABLE` | 503 | PostgreSQL or Redis unreachable, or too many requests at once |

Every operation under `/api/v1` can answer `408`, `429`, `500` and `503`, and every operation with a body can answer `400`, `413` and `415`. The tables below leave these out.

## Accounts and login

### `POST /api/v1/auth/login`

Authenticates a user with primary credentials.

- **Access:** none
- **Own rate limit:** `rate_limit.login_max_requests`

Body (`application/json`):

| Field | Type | Required | Meaning |
|---|---|---|---|
| `device_name` | string or null | no | Optional client device description. |
| `email` | string | yes | Account e-mail address. |
| `password` | string | yes | Plaintext candidate password. |

| Status | Meaning | Body |
|---|---|---|
| `200` | Authentication successful or MFA challenged | [`AuthTokensResponse`](#authtokensresponse) or [`MfaChallengeResponse`](#mfachallengeresponse) |
| `401` | Credentials refused. Unknown, locked, unverified and suspended accounts are not distinguished | [problem](#errors) |
| `403` | The request's `Origin` is not allowed | [problem](#errors) |
| `422` | Validation failed | [problem](#errors) |

### `POST /api/v1/auth/logout`

Logs out the user by revoking the current session and clearing cookies.

- **Access:** access token

Body (`application/json`, optional):

| Field | Type | Required | Meaning |
|---|---|---|---|
| `refresh_token` | string or null | no | Refresh token string. Optional if delivered via HTTP-only cookie. |

| Status | Meaning | Body |
|---|---|---|
| `204` | Session revoked and cookies cleared | none |
| `401` | Unauthenticated or invalid session | [problem](#errors) |
| `403` | Forbidden channel token submission | [problem](#errors) |
| `422` | Validation failed | [problem](#errors) |

### `POST /api/v1/auth/mfa/verify`

Completes authentication when Multi-Factor Authentication is challenged.

- **Access:** none
- **Own rate limit:** `rate_limit.mfa_max_requests`

Body (`application/json`):

| Field | Type | Required | Meaning |
|---|---|---|---|
| `code` | string | yes | 6-digit TOTP code or 8-character backup code. |
| `device_name` | string or null | no | Optional device description. |
| `mfa_ticket` | string | yes | Ephemeral challenge ticket from initial login. |

| Status | Meaning | Body |
|---|---|---|
| `200` | MFA verified; tokens issued | [`AuthTokensResponse`](#authtokensresponse) |
| `401` | Invalid code or expired MFA ticket | [problem](#errors) |
| `403` | The request's `Origin` is not allowed | [problem](#errors) |
| `422` | Validation failed | [problem](#errors) |

### `POST /api/v1/auth/refresh`

Rotates an existing refresh token and issues a fresh token pair.

- **Access:** refresh token, as cookie or in the body

Body (`application/json`, optional):

| Field | Type | Required | Meaning |
|---|---|---|---|
| `refresh_token` | string or null | no | Refresh token string. Optional if delivered via HTTP-only cookie. |

| Status | Meaning | Body |
|---|---|---|
| `200` | Tokens rotated successfully | [`AuthTokensResponse`](#authtokensresponse) |
| `401` | Invalid token or replay attack detected | [problem](#errors) |
| `403` | Forbidden channel token submission | [problem](#errors) |
| `422` | Validation failed | [problem](#errors) |

### `POST /api/v1/auth/register`

Registers a new user account.

- **Access:** none
- **Own rate limit:** `rate_limit.register_max_requests`

Body (`application/json`):

| Field | Type | Required | Meaning |
|---|---|---|---|
| `email` | string | yes | Canonical account e-mail address. |
| `password` | string | yes | Candidate password (minimum 8 characters). |
| `username` | string or null | no | Optional alphanumeric username. |

| Status | Meaning | Body |
|---|---|---|
| `201` | Registration accepted; further steps are sent by e-mail. The answer is the same when the address already has an account | [`RegisterResponse`](#registerresponse) |
| `403` | The request's `Origin` is not allowed | [problem](#errors) |
| `409` | Username already exists | [problem](#errors) |
| `422` | Validation failed | [problem](#errors) |

### `POST /api/v1/auth/verify-email`

Verifies user's e-mail address via token link.

- **Access:** none

Body (`application/json`):

| Field | Type | Required | Meaning |
|---|---|---|---|
| `token` | string | yes | Opaque verification token from email. |

| Status | Meaning | Body |
|---|---|---|
| `200` | Email verified successfully | [`MessageResponse`](#messageresponse) |
| `401` | Invalid or expired verification token | [problem](#errors) |
| `403` | The request's `Origin` is not allowed | [problem](#errors) |
| `422` | Validation failed | [problem](#errors) |

## Passwords

### `POST /api/v1/password/change`

Changes the authenticated caller's password.

- **Access:** access token with a [recent login](#recent-login)
- **Own rate limit:** `rate_limit.password_change_max_requests`

Body (`application/json`):

| Field | Type | Required | Meaning |
|---|---|---|---|
| `current_password` | string | yes | Current plaintext password to confirm authority. |
| `new_password` | string | yes | New plaintext candidate password. |

| Status | Meaning | Body |
|---|---|---|
| `200` | Password changed successfully | [`MessageResponse`](#messageresponse) |
| `401` | Invalid current credentials or unauthenticated | [problem](#errors) |
| `403` | Step-up authentication required | [problem](#errors) |
| `422` | Validation failed or password in history / breached | [problem](#errors) |

### `POST /api/v1/password/forgot`

Triggers password reset email workflow with anti-enumeration protection.

- **Access:** none
- **Own rate limit:** `rate_limit.forgot_password_max_requests`

Body (`application/json`):

| Field | Type | Required | Meaning |
|---|---|---|---|
| `email` | string | yes | Account e-mail address. |

| Status | Meaning | Body |
|---|---|---|
| `200` | Password reset request accepted | [`MessageResponse`](#messageresponse) |
| `403` | The request's `Origin` is not allowed | [problem](#errors) |
| `422` | Validation failed | [problem](#errors) |

### `POST /api/v1/password/reset`

Completes password reset using a single-use token.

- **Access:** none
- **Own rate limit:** `rate_limit.password_reset_max_requests`

Body (`application/json`):

| Field | Type | Required | Meaning |
|---|---|---|---|
| `new_password` | string | yes | New plaintext candidate password. |
| `token` | string | yes | Opaque reset token from email. |

| Status | Meaning | Body |
|---|---|---|
| `200` | Password reset successful | [`MessageResponse`](#messageresponse) |
| `401` | Invalid or expired reset token | [problem](#errors) |
| `403` | The request's `Origin` is not allowed | [problem](#errors) |
| `422` | Validation failed or password in history / breached | [problem](#errors) |

## Second factor

### `POST /api/v1/mfa/disable`

Disables MFA on the authenticated caller's account after confirming password.

- **Access:** access token with a [recent login](#recent-login)
- **Own rate limit:** `rate_limit.mfa_max_requests`

Body (`application/json`):

| Field | Type | Required | Meaning |
|---|---|---|---|
| `current_password` | string | yes | Current account plaintext password. |

| Status | Meaning | Body |
|---|---|---|
| `200` | MFA disabled | [`MessageResponse`](#messageresponse) |
| `401` | Invalid credentials or unauthenticated | [problem](#errors) |
| `403` | Step-up authentication required | [problem](#errors) |
| `422` | Validation failed | [problem](#errors) |

### `POST /api/v1/mfa/enable`

Verifies first TOTP code and finalizes enabling MFA.

- **Access:** access token with a [recent login](#recent-login)
- **Own rate limit:** `rate_limit.mfa_max_requests`

Body (`application/json`):

| Field | Type | Required | Meaning |
|---|---|---|---|
| `code` | string | yes | 6-digit TOTP code generated by authenticator app. |

| Status | Meaning | Body |
|---|---|---|
| `200` | MFA enabled; backup codes returned | [`TotpEnabledResponse`](#totpenabledresponse) |
| `401` | Invalid verification code or setup expired | [problem](#errors) |
| `403` | Step-up authentication required | [problem](#errors) |
| `422` | Validation failed | [problem](#errors) |

### `POST /api/v1/mfa/setup`

Initiates TOTP setup, generating a new secret and QR code.

- **Access:** access token with a [recent login](#recent-login)

| Status | Meaning | Body |
|---|---|---|
| `200` | TOTP setup initiated | [`TotpSetupResponse`](#totpsetupresponse) |
| `401` | Unauthenticated | [problem](#errors) |
| `403` | Step-up authentication required | [problem](#errors) |

## Passkeys

### `POST /api/v1/auth/passkeys/login/finish`

Completes discoverable passkey login, issuing access and refresh tokens.

- **Access:** none

Body (`application/json`):

| Field | Type | Required | Meaning |
|---|---|---|---|
| `challenge_id` | string (uuid) | yes | Challenge identifier received from login start. |
| `credential` | object | yes | WebAuthn assertion credential from authenticator. |

| Status | Meaning | Body |
|---|---|---|
| `200` | Authentication successful; tokens issued | [`AuthTokensResponse`](#authtokensresponse) |
| `401` | Invalid credentials or verification failed | [problem](#errors) |
| `403` | The request's `Origin` is not allowed | [problem](#errors) |
| `422` | Validation failed | [problem](#errors) |

### `POST /api/v1/auth/passkeys/login/start`

Initiates discoverable passkey login (usernameless authentication).

- **Access:** none

| Status | Meaning | Body |
|---|---|---|
| `200` | Discoverable authentication challenge created | [`PasskeyLoginStartResponse`](#passkeyloginstartresponse) |
| `403` | The request's `Origin` is not allowed | [problem](#errors) |

### `POST /api/v1/auth/passkeys/register/finish`

Completes WebAuthn passkey registration and persists the new credential.

- **Access:** access token with a [recent login](#recent-login)

Body (`application/json`):

| Field | Type | Required | Meaning |
|---|---|---|---|
| `challenge_id` | string (uuid) | yes | Challenge identifier received from registration start. |
| `credential` | object | yes | WebAuthn registration credential from authenticator. |
| `name` | string or null | no | Optional label for the passkey device (e.g. `MacBook` `TouchID`, `YubiKey`). |

| Status | Meaning | Body |
|---|---|---|
| `201` | Passkey credential registered successfully | [`PasskeyRegistrationFinishResponse`](#passkeyregistrationfinishresponse) |
| `400` | Challenge expired or invalid | [problem](#errors) |
| `401` | Authentication required or verification failed | [problem](#errors) |
| `403` | Step-up authentication required | [problem](#errors) |
| `422` | Validation failed | [problem](#errors) |

### `POST /api/v1/auth/passkeys/register/start`

Initiates WebAuthn passkey registration for the authenticated user.

- **Access:** access token with a [recent login](#recent-login)

| Status | Meaning | Body |
|---|---|---|
| `200` | Passkey registration challenge created | [`PasskeyRegistrationStartResponse`](#passkeyregistrationstartresponse) |
| `401` | Authentication required | [problem](#errors) |
| `403` | Step-up authentication required | [problem](#errors) |

### `GET /api/v1/users/me/passkeys`

Lists all passkey credentials registered for the authenticated user.

- **Access:** access token

| Status | Meaning | Body |
|---|---|---|
| `200` | List of registered passkeys | array of [`PasskeyItemResponse`](#passkeyitemresponse) |
| `401` | Authentication required | [problem](#errors) |

### `DELETE /api/v1/users/me/passkeys/{id}`

Deletes a passkey credential owned by the authenticated user.

- **Access:** access token with a [recent login](#recent-login)
- **Path parameter** `id`: Passkey unique identifier

| Status | Meaning | Body |
|---|---|---|
| `204` | Passkey deleted successfully | none |
| `401` | Authentication required | [problem](#errors) |
| `403` | Forbidden (passkey belongs to another user, or step-up authentication required) | [problem](#errors) |
| `404` | Passkey not found | [problem](#errors) |

## External providers

### `GET /api/v1/auth/oauth/{provider}/callback`

Processes an external `OAuth2` identity provider redirect callback (`GET`).

- **Access:** none
- **Path parameter** `provider`: OAuth provider ('google', 'github', or 'apple')
- **Query parameter** `code`: Authorization code issued by provider.
- **Query parameter** `state`: Anti-CSRF state parameter returned by provider.

| Status | Meaning | Body |
|---|---|---|
| `200` | Authentication successful (tokens issued), or an MFA challenge when the account has MFA enabled | [`AuthTokensResponse`](#authtokensresponse) or [`MfaChallengeResponse`](#mfachallengeresponse) |
| `401` | Invalid credentials or code exchange failed | [problem](#errors) |
| `403` | Invalid or expired anti-CSRF state parameter | [problem](#errors) |
| `422` | Validation failed | [problem](#errors) |

### `POST /api/v1/auth/oauth/{provider}/callback`

Processes an external `OAuth2` identity provider `form_post` callback (`POST`, used by Apple Sign-In).

- **Access:** none
- **Path parameter** `provider`: OAuth provider ('apple', 'google', or 'github')

Body (`application/x-www-form-urlencoded`):

| Field | Type | Required | Meaning |
|---|---|---|---|
| `code` | string | yes | Authorization code issued by provider. |
| `state` | string | yes | Anti-CSRF state parameter returned by provider. |

| Status | Meaning | Body |
|---|---|---|
| `200` | Authentication successful (tokens issued), or an MFA challenge when the account has MFA enabled | [`AuthTokensResponse`](#authtokensresponse) or [`MfaChallengeResponse`](#mfachallengeresponse) |
| `401` | Invalid credentials or code exchange failed | [problem](#errors) |
| `403` | Invalid or expired anti-CSRF state parameter | [problem](#errors) |
| `422` | Validation failed | [problem](#errors) |

### `GET /api/v1/auth/oauth/{provider}/url`

Generates an external `OAuth2` authorization URL.

- **Access:** none
- **Path parameter** `provider`: OAuth provider ('google', 'github', or 'apple')

| Status | Meaning | Body |
|---|---|---|
| `200` | Authorization URL and state generated | [`OAuthUrlResponse`](#oauthurlresponse) |
| `403` | The provider is not enabled | [problem](#errors) |
| `422` | Unsupported provider | [problem](#errors) |

## Sessions

### `GET /api/v1/sessions`

Lists all active sessions for the authenticated caller.

- **Access:** access token
- **Query parameter** `limit`: Maximum number of sessions to return (1-100, default 20).
- **Query parameter** `offset`: Offset for pagination (default 0).

| Status | Meaning | Body |
|---|---|---|
| `200` | Active sessions list | array of [`SessionResponse`](#sessionresponse) |
| `401` | Unauthenticated | [problem](#errors) |
| `422` | Validation failed | [problem](#errors) |

### `DELETE /api/v1/sessions`

Revokes all active sessions for the user, exempting the caller's current session.

- **Access:** access token with a [recent login](#recent-login)

| Status | Meaning | Body |
|---|---|---|
| `204` | All other sessions revoked | none |
| `401` | Unauthenticated | [problem](#errors) |
| `403` | Step-up authentication required | [problem](#errors) |

### `DELETE /api/v1/sessions/{id}`

Revokes a specific session belonging to the authenticated caller.

- **Access:** access token
- **Path parameter** `id`: Session identifier (UUIDv7)

| Status | Meaning | Body |
|---|---|---|
| `204` | Session revoked | none |
| `401` | Unauthenticated | [problem](#errors) |
| `403` | Session belongs to another user | [problem](#errors) |
| `404` | Session not found | [problem](#errors) |

## Profile and personal data

### `GET /api/v1/users/me`

Retrieves the profile for the authenticated caller.

- **Access:** access token

| Status | Meaning | Body |
|---|---|---|
| `200` | Caller profile | [`UserProfileResponse`](#userprofileresponse) |
| `401` | Unauthenticated | [problem](#errors) |

### `DELETE /api/v1/users/me`

Schedules the authenticated caller's account for permanent deletion after the grace period.

- **Access:** access token with a [recent login](#recent-login)

| Status | Meaning | Body |
|---|---|---|
| `200` | Account deletion scheduled | [`DeletionScheduledResponse`](#deletionscheduledresponse) |
| `401` | Unauthenticated | [problem](#errors) |
| `403` | Step-up authentication required | [problem](#errors) |
| `409` | Account cannot be scheduled for deletion | [problem](#errors) |

### `PATCH /api/v1/users/me`

Updates attributes on the authenticated caller's profile.

- **Access:** access token

Body (`application/json`):

| Field | Type | Required | Meaning |
|---|---|---|---|
| `username` | string or null | no | New username, or `null` to remove it. A request without this field changes nothing. |

| Status | Meaning | Body |
|---|---|---|
| `200` | Profile updated | [`UserProfileResponse`](#userprofileresponse) |
| `401` | Unauthenticated | [problem](#errors) |
| `403` | The request's `Origin` is not allowed | [problem](#errors) |
| `409` | Username already taken | [problem](#errors) |
| `422` | Validation failed | [problem](#errors) |

### `POST /api/v1/users/me/deletion/cancel`

Cancels a pending account deletion during the grace period and restores `active` status.

- **Access:** access token of an account that is pending deletion

| Status | Meaning | Body |
|---|---|---|
| `200` | Scheduled deletion cancelled; account active | [`UserProfileResponse`](#userprofileresponse) |
| `401` | Unauthenticated | [problem](#errors) |
| `403` | Account is not pending deletion | [problem](#errors) |
| `409` | Deletion grace period has already elapsed | [problem](#errors) |

### `GET /api/v1/users/me/export`

Exports all personal data held for the authenticated caller in JSON format (KVKK/GDPR).

- **Access:** access token with a [recent login](#recent-login)

| Status | Meaning | Body |
|---|---|---|
| `200` | Personal data export bundle | [`UserDataExportResponse`](#userdataexportresponse) |
| `401` | Unauthenticated | [problem](#errors) |
| `403` | Step-up authentication required | [problem](#errors) |

## Realtime tickets

### `POST /api/v1/auth/ws-ticket`

Issues a short-lived (15s) single-use WebSocket/WebRTC ticket for the authenticated session.

- **Access:** access token

| Status | Meaning | Body |
|---|---|---|
| `200` | WebSocket ephemeral ticket successfully issued | [`WsTicketResponse`](#wsticketresponse) |
| `401` | Unauthenticated or invalid access token | [problem](#errors) |
| `403` | Account not active or forbidden | [problem](#errors) |

### `POST /api/v1/auth/ws-ticket/verify`

Verifies and atomically consumes a single-use WebSocket ticket (internal endpoint for realtime gateways).

- **Access:** `X-Gateway-Secret` header, if `auth.ws_gateway_secret` is set

Body (`application/json`):

| Field | Type | Required | Meaning |
|---|---|---|---|
| `ticket` | string | yes | Opaque ticket to verify and consume. |

| Status | Meaning | Body |
|---|---|---|
| `200` | Ticket successfully verified and consumed | [`VerifyWsTicketResponse`](#verifywsticketresponse) |
| `401` | Gateway secret missing/invalid (when configured), or ticket is invalid, expired, already consumed, or session revoked | [problem](#errors) |
| `403` | The request's `Origin` is not allowed | [problem](#errors) |
| `422` | Validation failed | [problem](#errors) |

## Administration

### `GET /api/v1/admin/users`

Retrieves a paginated list of all users.

- **Access:** access token, role `admin` or `superadmin`
- **Query parameter** `page`: 1-based page number (default: 1).
- **Query parameter** `per_page`: Number of items per page (default: 20, max: 100).

| Status | Meaning | Body |
|---|---|---|
| `200` | Paginated list of users | [`PaginatedUsersResponse`](#paginatedusersresponse) |
| `401` | Unauthenticated | [problem](#errors) |
| `403` | Insufficient permissions (admin required) | [problem](#errors) |
| `422` | Invalid pagination parameters | [problem](#errors) |

### `POST /api/v1/admin/users/{id}/ban`

Administratively bans a user and revokes all of their active sessions.

- **Access:** access token with a [recent login](#recent-login), role `admin` or `superadmin`
- **Path parameter** `id`: Target user ID to ban

Body (`application/json`, optional):

| Field | Type | Required | Meaning |
|---|---|---|---|
| `reason` | string or null | no | Optional administrative reason for the ban. |

| Status | Meaning | Body |
|---|---|---|
| `200` | User successfully banned | [`BanUserResponse`](#banuserresponse) |
| `401` | Unauthenticated | [problem](#errors) |
| `403` | Not an administrator, no recent step-up login, or the target has the same or a higher role | [problem](#errors) |
| `404` | Target user not found | [problem](#errors) |
| `422` | Validation failed | [problem](#errors) |

### `POST /api/v1/admin/users/{id}/unban`

Restores a suspended user account to active status.

- **Access:** access token with a [recent login](#recent-login), role `admin` or `superadmin`
- **Path parameter** `id`: Target user ID to unban

| Status | Meaning | Body |
|---|---|---|
| `200` | User successfully unbanned | [`UnbanUserResponse`](#unbanuserresponse) |
| `401` | Unauthenticated | [problem](#errors) |
| `403` | Not an administrator, no recent step-up login, or the target has the same or a higher role | [problem](#errors) |
| `404` | Target user not found | [problem](#errors) |

## Discovery and health

### `GET /.well-known/jwks.json`

Serves the public Ed25519 JSON Web Key Set (JWKS) document.

- **Access:** none

| Status | Meaning | Body |
|---|---|---|
| `200` | RFC 7517 / RFC 8037 JWKS document | object |

### `GET /health/live`

Liveness probe: succeeds whenever the process can serve HTTP requests.

- **Access:** none

| Status | Meaning | Body |
|---|---|---|
| `200` | The process is alive | [`HealthResponse`](#healthresponse) |

### `GET /health/ready`

Readiness probe: validates connectivity to primary dependencies (PostgreSQL & Redis).

- **Access:** none

| Status | Meaning | Body |
|---|---|---|
| `200` | The process and dependencies are healthy | [`HealthResponse`](#healthresponse) |
| `503` | Service dependency unavailable | [problem](#errors) |

## Response objects

### AdminUserItemResponse

| Field | Type | Required | Meaning |
|---|---|---|---|
| `created_at` | string (date-time) | yes | Creation timestamp. |
| `email` | string | yes | Canonical e-mail address. |
| `email_verified` | boolean | yes | Whether email address has been confirmed. |
| `id` | string | yes | Unique user identifier. |
| `mfa_enabled` | boolean | yes | Whether MFA is enabled. |
| `role` | string | yes | Authorization role (e.g. `user`, `admin`). |
| `status` | string | yes | Current account lifecycle status (e.g. `active`, `suspended`). |
| `updated_at` | string (date-time) | yes | Last update timestamp. |
| `username` | string or null | no | Alphanumeric username, if set. |

### AuthTokensResponse

| Field | Type | Required | Meaning |
|---|---|---|---|
| `access_token` | string or null | no | RFC 9068 `EdDSA` Access Token JWT (omitted in cookie delivery mode). |
| `expires_in` | integer (int64) | yes | Access token validity duration in seconds. |
| `refresh_token` | string or null | no | High-entropy `Base64URL` opaque refresh token (omitted in cookie delivery mode). |
| `session_id` | string | yes | Session identifier tied to these tokens. |
| `token_type` | string | yes | `OAuth2` token type, always "Bearer". |

### BanUserResponse

| Field | Type | Required | Meaning |
|---|---|---|---|
| `banned` | boolean | yes | Whether user is currently banned. |
| `id` | string | yes | User identifier. |
| `status` | string | yes | Updated account status (`suspended`). |

### DeletionScheduledResponse

| Field | Type | Required | Meaning |
|---|---|---|---|
| `deletion_scheduled_at` | string (date-time) | yes | Timestamp when permanent anonymization/purging becomes eligible. |
| `grace_days` | integer (int32) | yes | Configured grace period in days. |
| `status` | string | yes | Account lifecycle status (`pending_deletion`). |

### ExportedAuditLogResponse

| Field | Type | Required | Meaning |
|---|---|---|---|
| `actor_ip` | string or null | no | Client address of the request. |
| `created_at` | string (date-time) | yes | Time of the event. |
| `event_status` | string | yes | Outcome: `success`, `failure` or `blocked`. |
| `event_type` | string | yes | What happened, for example `login_success`. |
| `id` | string | yes | Identifier of the entry. |
| `metadata` | object | yes | Details of the event. |
| `user_agent` | string or null | no | `User-Agent` header of the request. |

### ExportedOAuthAccountResponse

| Field | Type | Required | Meaning |
|---|---|---|---|
| `created_at` | string (date-time) | yes | Time the account was linked. |
| `id` | string | yes | Identifier of the link. |
| `provider` | string | yes | External provider: `google`, `github` or `apple`. |
| `provider_user_id` | string | yes | Account identifier at the provider. |

### ExportedPasskeyResponse

| Field | Type | Required | Meaning |
|---|---|---|---|
| `created_at` | string (date-time) | yes | Creation time. |
| `id` | string | yes | Passkey identifier. |
| `last_used_at` | string or null (date-time) | no | Time of the last sign-in with it. |
| `name` | string | yes | Name the user gave to the passkey. |

### ExportedSessionResponse

| Field | Type | Required | Meaning |
|---|---|---|---|
| `amr` | array of string | yes | Ways the user proved their identity, for example `pwd` or `mfa`. |
| `created_at` | string (date-time) | yes | Creation time. |
| `device_name` | string or null | no | Name the client gave to the device. |
| `expires_at` | string (date-time) | yes | Time the session ends without a refresh. |
| `id` | string | yes | Session identifier. |
| `ip_address` | string | yes | Client address the session was started or last refreshed from. |
| `last_active_at` | string (date-time) | yes | Time of the last use. |
| `revoked_at` | string or null (date-time) | no | Time the session was ended, `null` while it is active. |
| `user_agent` | string or null | no | `User-Agent` header of the client. |

### HealthResponse

| Field | Type | Required | Meaning |
|---|---|---|---|
| `status` | `HealthStatus` | yes | Always `ok` while the process is healthy. |

### MessageResponse

| Field | Type | Required | Meaning |
|---|---|---|---|
| `message` | string | yes | Descriptive status message. |

### MfaChallengeResponse

| Field | Type | Required | Meaning |
|---|---|---|---|
| `expires_in_secs` | integer (int64) | yes | Lifetime of ticket in seconds. |
| `mfa_ticket` | string | yes | Ephemeral ticket required to complete MFA verification. |

### OAuthUrlResponse

| Field | Type | Required | Meaning |
|---|---|---|---|
| `state` | string | yes | Anti-CSRF state token. |
| `url` | string | yes | External provider authorization URL with parameters and CSRF state token. |

### PaginatedUsersResponse

| Field | Type | Required | Meaning |
|---|---|---|---|
| `items` | array of [`AdminUserItemResponse`](#adminuseritemresponse) | yes | List of user items on the current page. |
| `page` | integer (int64) | yes | Current page (1-based). |
| `per_page` | integer (int32) | yes | Items per page. |
| `total` | integer (int64) | yes | Total count of users across all pages. |
| `total_pages` | integer (int64) | yes | Total calculated pages. |

### PasskeyItemResponse

| Field | Type | Required | Meaning |
|---|---|---|---|
| `created_at` | string (date-time) | yes | Registration timestamp. |
| `id` | string (uuid) | yes | Unique passkey identifier. |
| `last_used_at` | string or null (date-time) | no | Timestamp when this passkey was last used, if ever. |
| `name` | string | yes | Device label. |

### PasskeyLoginStartResponse

| Field | Type | Required | Meaning |
|---|---|---|---|
| `challenge_id` | string (uuid) | yes | Opaque challenge identifier to return in the finish step. |
| `options` | object | yes | Credential request options to pass to `navigator.credentials.get()`. |

### PasskeyRegistrationFinishResponse

| Field | Type | Required | Meaning |
|---|---|---|---|
| `created_at` | string (date-time) | yes | Registration timestamp. |
| `id` | string (uuid) | yes | Unique passkey identifier. |
| `name` | string | yes | Device label. |

### PasskeyRegistrationStartResponse

| Field | Type | Required | Meaning |
|---|---|---|---|
| `challenge_id` | string (uuid) | yes | Opaque challenge identifier to return in the finish step. |
| `options` | object | yes | Credential creation options to pass to `navigator.credentials.create()`. |

### RegisterResponse

| Field | Type | Required | Meaning |
|---|---|---|---|
| `email` | string | yes | Canonical e-mail address. |
| `status` | string | yes | Status a newly registered account has. |
| `verification_required` | boolean | yes | Whether e-mail confirmation is required. |

### SessionResponse

| Field | Type | Required | Meaning |
|---|---|---|---|
| `created_at` | string (date-time) | yes | Session creation timestamp. |
| `device_name` | string or null | no | Device or browser description. |
| `id` | string | yes | Session identifier (`UUIDv7` string). |
| `ip_address` | string | yes | Client IP address at last activity. |
| `is_current` | boolean | yes | Whether this session corresponds to the caller's current request. |
| `last_active_at` | string (date-time) | yes | Last activity timestamp. |
| `user_agent` | string or null | no | Client User-Agent header string. |

### TotpEnabledResponse

| Field | Type | Required | Meaning |
|---|---|---|---|
| `backup_codes` | array of string | yes | 10 single-use plaintext backup codes. Save these in a secure place. |

### TotpSetupResponse

| Field | Type | Required | Meaning |
|---|---|---|---|
| `qr_code_svg` | string | yes | Inline SVG QR code image string. |
| `secret` | string | yes | Base32 secret for manual entry into authenticator app. |

### UnbanUserResponse

| Field | Type | Required | Meaning |
|---|---|---|---|
| `id` | string | yes | User identifier. |
| `status` | string | yes | Updated account status (`active`). |
| `unbanned` | boolean | yes | Whether user is currently unbanned. |

### UserDataExportResponse

| Field | Type | Required | Meaning |
|---|---|---|---|
| `audit_logs` | array of [`ExportedAuditLogResponse`](#exportedauditlogresponse) | yes | Security events of the account. |
| `exported_at` | string (date-time) | yes | Time of the export. |
| `oauth_accounts` | array of [`ExportedOAuthAccountResponse`](#exportedoauthaccountresponse) | yes | Linked external accounts. |
| `passkeys` | array of [`ExportedPasskeyResponse`](#exportedpasskeyresponse) | yes | Registered passkeys, without key material. |
| `profile` | [`UserProfileResponse`](#userprofileresponse) | yes | Profile of the account. |
| `sessions` | array of [`ExportedSessionResponse`](#exportedsessionresponse) | yes | Sessions, ended ones included. |
| `truncated` | boolean | yes | `true` when the bundle is incomplete because a listing hit the record cap. |

### UserProfileResponse

| Field | Type | Required | Meaning |
|---|---|---|---|
| `created_at` | string (date-time) | yes | Account creation timestamp. |
| `email` | string | yes | Primary e-mail address. |
| `id` | string | yes | User identifier (`UUIDv7` string). |
| `mfa_enabled` | boolean | yes | Whether Multi-Factor Authentication is currently enabled. |
| `status` | string | yes | Account lifecycle status. |
| `username` | string or null | no | Alphanumeric username, if set. |

### VerifyWsTicketResponse

| Field | Type | Required | Meaning |
|---|---|---|---|
| `role` | string | yes | Assigned authorization role. |
| `sid` | string | yes | Associated session identifier (`UUIDv7` string). |
| `sub` | string | yes | Subject user identifier (`UUIDv7` string). |

### WsTicketResponse

| Field | Type | Required | Meaning |
|---|---|---|---|
| `expires_in` | integer (int64) | no | Lifetime of ticket in seconds. |
| `ticket` | string | yes | 32-byte `Base64URL` ephemeral ticket. |
