# Korgan Operational Failure & Troubleshooting Guide

Exhaustive diagnostic and failure-resolution guide for **Korgan (`korgan`)**. This guide is formatted in strict accordance with the **"Symptom / Error Code" -> "Root Cause" -> "Immediate Solution (Code/Config Snippet)"** paradigm.

---

## Index of Operational Incidents

1. [422 Unprocessable Entity (`VALIDATION_FAILED`): Ambiguous Refresh Token Injection](#1-422-unprocessable-entity-ambiguous-refresh-token-injection)
2. [403 Forbidden (`AUTH_FORBIDDEN`): Step-Up Authentication Required](#2-403-forbidden-auth_forbidden-step-up-authentication-required)
3. [401 Unauthorized (`AUTH_TOKEN_INVALID` / `AUTH_UNAUTHENTICATED`): WebSocket Ticket Rejection](#3-401-unauthorized-auth_token_invalid--auth_unauthenticated-websocket-ticket-rejection)
4. [Silent Cookie Dropping (`SameSite=Strict`): Cross-Site / Reverse Proxy Session Loss](#4-silent-cookie-dropping-samesitestrict-in-reverse-proxy)
5. [401 Unauthorized (`AUTH_TOKEN_INVALID`): Clock Skew in Distributed JWT Validation](#5-401-unauthorized-clock-skew-in-jwt-validation)
6. [503 Service Unavailable (`SERVICE_UNAVAILABLE`): Rate Limiter Fail-Closed Mode](#6-503-service-unavailable-rate-limiter-fail-closed-on-redis-outage)
7. [409 Conflict (`RESOURCE_CONFLICT`): Username Collision](#7-409-conflict-username-collision)
8. [401 Unauthorized (`AUTH_TOKEN_REUSE_DETECTED`): Token Family Compromise Incident](#8-401-unauthorized-refresh-token-family-compromise)

---

## 1. 422 Unprocessable Entity: Ambiguous Refresh Token Injection

### Symptom / Error Code
The client receives HTTP `422 Unprocessable Entity` with `Content-Type: application/problem+json` upon calling `/api/v1/auth/refresh` or `/api/v1/auth/logout`:

```json
{
  "type": "https://errors.korgan.dev/validation/failed",
  "title": "Validation Failed",
  "status": 422,
  "detail": "One or more fields are invalid. See `errors` for details.",
  "instance": "urn:uuid:0192a8f0-7c1b-7000-8000-1a2b3c4d5e6f",
  "code": "VALIDATION_FAILED",
  "errors": [
    {
      "field": "refresh_token",
      "reason": "ambiguous token: token provided in both cookie and JSON body"
    }
  ]
}
```

### Root Cause
Korgan implements strict dual-mode channel separation to prevent injection attacks and browser state desynchronization. Sending a refresh token in **both** the `__Host-refresh_token` cookie **and** the JSON body (or sending body-only under `X-Client-Type: web` / `cookie_only` mode) returns `422 VALIDATION_FAILED`; sending an auth cookie under `X-Client-Type: mobile` / `cli` or `header_only` mode returns `403 AUTH_FORBIDDEN`. Unprefixed `refresh_token` cookies are ignored.

### Immediate Solution

**For Web Applications (`X-Client-Type: web`):**
Send cookies only. Do not populate the request body:
```javascript
// Fix: Provide empty body or omit body completely
await fetch("https://auth.example.com/api/v1/auth/refresh", {
  method: "POST",
  headers: {
    "X-Client-Type": "web"
  },
  credentials: "include"
});
```

**For Mobile / CLI Applications (`X-Client-Type: mobile` or `X-Client-Type: cli`):**
Do not pass Cookie headers. Provide the refresh token exclusively in the JSON payload:
```bash
curl -X POST https://auth.example.com/api/v1/auth/refresh \
  -H "X-Client-Type: mobile" \
  -H "Content-Type: application/json" \
  -d '{"refresh_token": "0192a8f07c1b700080001a2b3c4d5e6f..."}'
```

---

## 2. 403 Forbidden (`AUTH_FORBIDDEN`): Step-Up Authentication Required

### Symptom / Error Code
A user attempting sensitive account operations (e.g. `POST /api/v1/password/change`, `DELETE /api/v1/sessions`, or `POST /api/v1/auth/passkeys/register/start`) receives HTTP `403 Forbidden` (`AUTH_FORBIDDEN`):

```json
{
  "type": "https://errors.korgan.dev/auth/forbidden",
  "title": "Forbidden",
  "status": 403,
  "detail": "recent re-authentication required: auth_time older than 15 minutes",
  "instance": "urn:uuid:0192a8f1-8a2c-7000-8000-2b3c4d5e6f7a",
  "code": "AUTH_FORBIDDEN"
}
```
Or:
```json
{
  "type": "https://errors.korgan.dev/auth/forbidden",
  "title": "Forbidden",
  "status": 403,
  "detail": "step-up authentication required: token must have 'mfa' or 'passkey' amr claim",
  "instance": "urn:uuid:0192a8f1-8a2c-7000-8000-2b3c4d5e6f7a",
  "code": "AUTH_FORBIDDEN"
}
```
*(All step-up rejections use the wire error code `AUTH_FORBIDDEN` at `https://errors.korgan.dev/auth/forbidden`.)*

### Root Cause
1. **Stale `auth_time`**: The user logged in more than 15 minutes (900 seconds) ago. Even if access tokens were continuously refreshed, RFC 7519 / OIDC `auth_time` preserves the initial login timestamp across token family rotations.
2. **Missing AMR Claim**: The user has enrolled TOTP MFA or a FIDO2 Passkey, but is presenting a token created solely with password authentication (`amr: ["pwd"]`).

### Immediate Solution
Prompt the user to perform interactive step-up verification before calling sensitive endpoints:

```typescript
async function executeSensitiveAction(actionFn: () => Promise<Response>) {
  let res = await actionFn();
  if (res.status === 403) {
    const error = await res.json();
    if (error.detail?.includes("step-up") || error.detail?.includes("recent re-authentication")) {
      // Prompt user to re-authenticate with TOTP or biometric Passkey
      await triggerMfaOrPasskeyReauthModal();
      // Retry action with the fresh access token
      res = await actionFn();
    }
  }
  return res;
}
```

---

## 3. 401 Unauthorized (`AUTH_TOKEN_INVALID` / `AUTH_UNAUTHENTICATED`): WebSocket Ticket Rejection

### Symptom / Error Code
The real-time gateway or microservice receives HTTP `401 Unauthorized` (`AUTH_TOKEN_INVALID`, or `AUTH_UNAUTHENTICATED` when `X-Gateway-Secret` fails) when verifying a client's WebSocket ticket (`POST /api/v1/auth/ws-ticket/verify`):

```json
{
  "type": "https://errors.korgan.dev/auth/token-invalid",
  "title": "Invalid Token",
  "status": 401,
  "detail": "The provided token is invalid.",
  "instance": "urn:uuid:0192a8f2-9b3d-7000-8000-3c4d5e6f7a8b",
  "code": "AUTH_TOKEN_INVALID"
}
```
*(If `auth.ws_gateway_secret` is set and the `X-Gateway-Secret` header is missing or mismatched, Korgan returns `401` with `type: "https://errors.korgan.dev/auth/unauthenticated"` and `code: "AUTH_UNAUTHENTICATED"`.)*

### Root Cause
1. **Ticket Expiration**: The client took longer than 15 seconds between obtaining the ticket (`POST /api/v1/auth/ws-ticket`) and initiating the WebSocket connection.
2. **Ticket Replay / Double Consumption**: The gateway or client sent multiple verification requests for the same ticket. Tickets are consumed atomically via Redis `GETDEL`.
3. **Session Revocation**: The user's underlying session was revoked or banned before connection establishment.

### Immediate Solution
1. Ensure the frontend requests the ticket immediately before opening the WebSocket socket:
   ```javascript
   // Anti-pattern: Pre-fetching tickets at page load
   // Recommended pattern: Just-in-Time ticket issuance
   async function connectWebSocket() {
     const ticketRes = await fetch("/api/v1/auth/ws-ticket", {
       method: "POST",
       headers: { Authorization: `Bearer ${getAccessToken()}` }
     });
     const { ticket } = await ticketRes.json();
     
     // Connect immediately
     const ws = new WebSocket(`wss://gateway.example.com/ws?ticket=${ticket}`);
   }
   ```
2. In the Gateway, verify the ticket exactly once during the connection handshake and discard it.

---

## 4. Silent Cookie Dropping (`SameSite=Strict`) in Reverse Proxy

### Symptom
Web users log in successfully (`200 OK`), but subsequent requests to authenticated endpoints return `401 Unauthorized`. Browser developer tools show that cookies were issued but are not attached to subsequent requests.

### Root Cause
1. **Cross-Origin Deployment**: Frontend is on `app.example.com` while Korgan API is on `api.example.com` without proper site-level cookie scoping. `SameSite=Strict` drops cookies during cross-site navigations.
2. **Browser Rejection over Plain HTTP**: Korgan always marks `__Host-access_token` and `__Host-refresh_token` with the `Secure` attribute. If traffic reaches the browser over plain `http://` (or TLS terminates at a proxy without HTTPS between the browser and edge), browsers refuse to store or send `Secure` `__Host-` cookies. Forward `X-Forwarded-Proto: https` at the proxy for downstream services/origin consistency.
3. **Missing `__Host-` Prefix Invariants**: RFC 6265bis mandates that `__Host-` cookies must have `Secure; Path=/` and must omit the `Domain` attribute.

### Immediate Solution
Configure your reverse proxy (Nginx) to forward protocol headers and match trusted proxy CIDRs:

```nginx
# /etc/nginx/conf.d/korgan.conf
location / {
    proxy_pass http://127.0.0.1:8080;
    proxy_http_version 1.1;
    
    # Preserve original client protocol and IP
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto https; # Enforce HTTPS indicator
}
```

And in `config/default.toml` or environment:
```toml
[server]
public_base_url = "https://iam.example.com"
cors_allowed_origins = ["https://app.example.com"]
```

---

## 5. 401 Unauthorized: Clock Skew in JWT Validation

### Symptom / Error Code
Microservices verifying Korgan access tokens intermittently reject valid tokens immediately after login with `token used before issued` or `token expired`.

### Root Cause
Network Time Protocol (NTP) desynchronization across distributed server nodes. If a gateway node's clock runs slightly behind or ahead of Korgan's clock, JWT timestamp assertions (`iat`, `nbf`, `exp`) will fail unless a clock skew margin is configured.

### Immediate Solution
1. Korgan includes a built-in **60-second NTP clock skew tolerance** in JWT verification (`iat`, `nbf`, `auth_time`) and a **30-second** forward clock skew tolerance in `StepUpUser` `auth_time` checks.
2. In downstream microservices validating Korgan JWTs, configure a 30-to-60-second leeway in your JWT validator:

```rust
// In Rust jsonwebtoken / biscuit validator:
let mut validation = Validation::new(Algorithm::EdDSA);
validation.leeway = 30; // 30 seconds clock skew tolerance
```
```javascript
// In Node.js jsonwebtoken / jose:
jwt.verify(token, publicKey, {
  algorithms: ['EdDSA'],
  clockTolerance: 30 // 30 seconds leeway
});
```

---

## 6. 503 Service Unavailable: Rate Limiter Fail-Closed on Redis Outage

### Symptom / Error Code
All API requests immediately fail with HTTP `503 Service Unavailable`:

```json
{
  "type": "https://errors.korgan.dev/server/service-unavailable",
  "title": "Service Unavailable",
  "status": 503,
  "detail": "The service is temporarily unavailable. Please retry later.",
  "instance": "urn:uuid:0192a8f3-aa4e-7000-8000-4d5e6f7a8b9c",
  "code": "SERVICE_UNAVAILABLE"
}
```

### Root Cause
**Fail-Closed Security Design**: Korgan's sliding-window rate limiter and session blacklist treat Redis network partitions as an availability/security boundary. To protect cryptographic primitives (Argon2id hashing) and enforce immediate session revocation during Redis unavailability, those layers always fail **closed** (internal Redis error details are logged server-side and never returned in the JSON body).

### Immediate Solution
1. Check Redis / Valkey container health:
   ```bash
   docker compose ps redis
   docker compose logs --tail 50 redis
   ```
2. Verify Redis connectivity from the host:
   ```bash
   redis-cli -u redis://localhost:6379 PING
   # Expected response: PONG
   ```
3. If running in a staging or development environment where high availability is not required, ensure Redis memory limits and max connection pools are tuned:
   ```dotenv
   REDIS_URL=redis://localhost:6379
   ```

---

## 7. 409 Conflict: Username Collision

### Symptom / Error Code
HTTP `409 Conflict` during user registration or a username change:

```json
{
  "type": "https://errors.korgan.dev/resource/conflict",
  "title": "Conflict",
  "status": 409,
  "detail": "The request conflicts with the current state of the resource.",
  "instance": "urn:uuid:0192a8f4-bb5f-7000-8000-5e6f7a8b9c0d",
  "code": "RESOURCE_CONFLICT"
}
```

### Root Cause
1. **Strict ASCII Usernames (`CITEXT` Uniqueness)**: Usernames are trimmed and restricted to 3–30 ASCII alphanumeric and underscore characters (`[A-Za-z0-9_]`), avoiding Unicode homoglyph spoofing (Unicode NFC normalization applies to passwords).

### Immediate Solution
Ask the user to choose another username.

An e-mail address that already has an account does **not** cause a `409`: the answer is the same `201` as for a new address, so that nobody can test which addresses are registered. The owner receives an e-mail saying that the account already exists. If a user reports that no verification link arrived, suggest signing in or `/api/v1/password/forgot`. The audit log contains a `register` entry with status `blocked` and reason `email_already_registered`.

Refused logins work the same way: locked, unverified and suspended accounts all answer `401 AUTH_INVALID_CREDENTIALS`, and the audit log holds the actual reason. `korgan user unlock --email <EMAIL>` clears a lockout.

---

## 8. 401 Unauthorized: Refresh Token Family Compromise

### Symptom / Error Code
A user is unexpectedly logged out across all devices and receives:

```json
{
  "type": "https://errors.korgan.dev/auth/token-reuse-detected",
  "title": "Refresh Token Reuse Detected",
  "status": 401,
  "detail": "The provided refresh token has already been rotated. For your security, the entire session family has been revoked.",
  "instance": "urn:uuid:0192a8f5-cc6a-7000-8000-6f7a8b9c0d1e",
  "code": "AUTH_TOKEN_REUSE_DETECTED"
}
```

### Root Cause
An attacker or misconfigured client presented an older, already rotated refresh token. Under RFC 6749 Section 10.4 guidelines, Korgan treats refresh token reuse as evidence of token compromise and automatically executes cascading revocation of the entire `token_family_id`.

### Immediate Solution
1. The user must log in again to establish a fresh session and token family.
2. Audit the client implementation to ensure it does not execute parallel, un-debounced refresh calls:
   ```typescript
   // Use a promise lock to prevent concurrent refresh requests
   let activeRefreshPromise: Promise<string> | null = null;
   
   async function getFreshToken(): Promise<string> {
     if (!activeRefreshPromise) {
       activeRefreshPromise = executeTokenRefresh().finally(() => {
         activeRefreshPromise = null;
       });
     }
     return activeRefreshPromise;
   }
   ```
