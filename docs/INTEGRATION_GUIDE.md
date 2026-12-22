# Integration guide

How to connect a client or a service to Korgan, with complete requests and answers. Read [what you must know first](USER_AND_INTEGRATION_GUIDE.md#connect-your-application), then the section for your kind of client. All fields are in the [API reference](API_REFERENCE.md).

1. [Browser](#1-browser)
2. [Mobile, desktop and command line](#2-mobile-desktop-and-command-line)
3. [Services that check tokens](#3-services-that-check-tokens)
4. [Realtime gateways](#4-realtime-gateways)
5. [Passkeys](#5-passkeys)
6. [Sign-in with Google, GitHub or Apple](#6-sign-in-with-google-github-or-apple)

The examples use `https://id.example.com` for Korgan and `https://app.example.com` for your site.

## 1. Browser

Send `X-Client-Type: web` and `credentials: "include"` with every request. Korgan then keeps the tokens in cookies that scripts cannot read, and leaves them out of the answer.

```javascript
const korgan = "https://id.example.com/api/v1";

function call(path, options = {}) {
  const headers = { "X-Client-Type": "web" };
  // Only with a body: an empty body announced as JSON gets 400.
  if (options.body) headers["Content-Type"] = "application/json";
  return fetch(korgan + path, { ...options, credentials: "include", headers });
}

const response = await call("/auth/login", {
  method: "POST",
  body: JSON.stringify({ email, password }),
});
const result = await response.json();
if (result.mfa_ticket) {
  // ask for the code, then POST { mfa_ticket, code } to /auth/mfa/verify
}
```

```http
HTTP/1.1 200 OK
Set-Cookie: __Host-access_token=...; HttpOnly; SameSite=Strict; Secure; Path=/; Max-Age=900
Set-Cookie: __Host-refresh_token=...; HttpOnly; SameSite=Strict; Secure; Path=/; Max-Age=2592000
Content-Type: application/json

{"token_type":"Bearer","expires_in":900,"session_id":"01a29ade-7e5c-71b7-9702-b0d7c0e37350"}
```

When a request gets `401`, refresh once and repeat it. Share the refresh between all callers, because a refresh token works only once:

```javascript
let refreshing = null;

async function authorizedCall(path, options) {
  const response = await call(path, options);
  if (response.status !== 401) return response;
  refreshing ??= call("/auth/refresh", { method: "POST" }).finally(() => {
    refreshing = null;
  });
  const refreshed = await refreshing;
  // 409: another tab refreshed at the same moment, its cookies are already in place
  if (!refreshed.ok && refreshed.status !== 409) {
    location.href = "/login";
    return response;
  }
  return call(path, options);
}
```

Never put the refresh token into the body here. A body token from a web client gets `422`.

Your page must be on the same site as Korgan and listed in `server.cors_allowed_origins`. Cookies need HTTPS.

## 2. Mobile, desktop and command line

Without `X-Client-Type: web`, the tokens are in the answer and no cookies are set:

```bash
curl -X POST https://id.example.com/api/v1/auth/login -H 'Content-Type: application/json' -d '{"email":"ada@example.com","password":"seven quiet lanterns drift north","device_name":"Ada phone"}'
```

```json
{
  "access_token": "eyJ0eXAiOiJhdCtqd3QiLCJhbGciOiJFZERTQSJ9...",
  "refresh_token": "rg_GmV0JYfDEzxMJIjtSNvoiqAv1TQu875zr_CJPO2Y",
  "token_type": "Bearer",
  "expires_in": 900,
  "session_id": "01a29ade-7d15-7736-8549-9cc06f8beb22"
}
```

Store the refresh token in the key store of the platform, for example Keychain or Keystore. Send the access token as `Authorization: Bearer`.

To refresh, send `{"refresh_token": "..."}` to `POST /api/v1/auth/refresh`. The answer has the same form, with a **new** refresh token and a **new** `session_id`. Save the refresh token before you use the new access token. If the connection breaks before the answer arrives, the old token is already used up, and the user has to log in again.

## 3. Services that check tokens

Your backend checks access tokens itself. Load the public keys from `https://id.example.com/.well-known/jwks.json`, and accept a token only if all of this holds:

1. The header has `alg` equal to `EdDSA` and `typ` equal to `at+jwt`, and `kid` names a key of the list.
2. The signature is correct.
3. `iss` equals `auth.issuer` and `aud` equals `auth.audience`.
4. `exp` is in the future. Allow at most 60 seconds of difference between the clocks.

Keep the keys for up to an hour, and load them again when a `kid` is unknown.

```json
{
  "sub": "01a29ade-7908-7736-bb0f-802e8baab471",
  "sid": "01a29ade-7d15-7736-8549-9cc06f8beb22",
  "iss": "https://id.example.com",
  "aud": "korgan",
  "exp": 1797895501,
  "iat": 1797894601,
  "jti": "01a29ade-7d1f-72c1-8cbd-21169c8e2ede",
  "auth_time": 1797894602,
  "amr": ["pwd"]
}
```

| Claim | Use |
|---|---|
| `sub` | ID of the user. Store this, not the e-mail address |
| `sid` | ID of the session. It changes with every refresh |
| `amr` | How the user logged in: `pwd`, `oauth`, `passkey`, and `mfa` if a second factor was used |
| `auth_time` | Time of the login. Require a recent one for sensitive actions |

**A token that passes these checks can belong to a session that was revoked a moment ago.** It then works at your service until `exp`, 15 minutes at most by default. If that is too long, shorten `auth.access_token_ttl_secs`, or look up the Redis key `korgan:blacklist:session:<sid>`: if it exists, refuse the token. The part before the first colon is `redis.key_prefix`.

## 4. Realtime gateways

Browsers cannot send headers when they open a WebSocket, and an access token in the address would end up in log files. Use a ticket instead. It works once and for 15 seconds.

```mermaid
sequenceDiagram
    participant C as Client
    participant K as Korgan
    participant G as Gateway
    C->>K: POST /auth/ws-ticket with the access token
    K-->>C: ticket
    C->>G: connect with the ticket
    G->>K: POST /auth/ws-ticket/verify with the gateway secret
    K-->>G: user, session and role
    G-->>C: connected
```

The client gets the ticket right before it connects:

```javascript
const { ticket } = await (await authorizedCall("/auth/ws-ticket", { method: "POST" })).json();
const socket = new WebSocket(`wss://realtime.example.com/ws?ticket=${ticket}`);
```

The gateway checks it exactly once:

```http
POST /api/v1/auth/ws-ticket/verify HTTP/1.1
Host: korgan.internal:8080
Content-Type: application/json
X-Gateway-Secret: YOUR_GATEWAY_SECRET

{"ticket":"TwHFpXogueXhY3ArR6TYtjYuDjItYCEc4FNr5bCekj4"}
```

```json
{
  "sub": "01a29ade-7908-7736-bb0f-802e8baab471",
  "sid": "01a29ade-7ea9-7674-8e82-616762adccfa",
  "role": "user"
}
```

`401` with `AUTH_TOKEN_INVALID` means the ticket is unknown, used, expired, or its session was revoked. `401` with `AUTH_UNAUTHENTICATED` means the gateway secret is wrong. Revoking a session does not close connections that are already open; the gateway has to end them itself, for example by limiting their duration.

## 5. Passkeys

Both ceremonies have a start and a finish call, and five minutes in between. The browser converts the options and the answer:

```javascript
const { challenge_id, options } = await (
  await authorizedCall("/auth/passkeys/register/start", { method: "POST" })
).json();
const credential = await navigator.credentials.create({
  publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(options.publicKey),
});
await authorizedCall("/auth/passkeys/register/finish", {
  method: "POST",
  body: JSON.stringify({ challenge_id, credential: credential.toJSON(), name: "My laptop" }),
});
```

To log in, use `/auth/passkeys/login/start`, `navigator.credentials.get()` with `parseRequestOptionsFromJSON`, and `/auth/passkeys/login/finish`. The user does not have to type an address.

Registering needs a login within the last 15 minutes. `webauthn.rp_id` must be the domain of your page or a parent of it. Do not change it later: all registered passkeys would stop working.

## 6. Sign-in with Google, GitHub or Apple

1. Register an application at the provider. The callback address is a page of yours, for example `https://app.example.com/signin/google`.
2. Set the four `oauth.<provider>` values, or six for Apple, and `enabled = true`. `redirect_uri` must equal the registered address.
3. When the user clicks, call `GET /api/v1/auth/oauth/google/url` from the browser with `credentials: "include"`. This sets a cookie that the callback needs. Then go to the returned `url`.
4. The provider sends the user to your page with `code` and `state` in the address. Pass both on, again with cookies:

```javascript
const response = await call(`/auth/oauth/google/callback${location.search}`);
```

Apple sends `code` and `state` as a form with `POST`, which a static page cannot read. Let your server answer that request with a page that contains both values, and call `/auth/oauth/apple/callback?code=...&state=...` from there. Do not name Korgan's own address as the return address in a web application: the user would see the JSON answer.

The answer is the same as after a password login, including a possible `mfa_ticket`. The sign-in must finish within ten minutes, and the provider must report a verified e-mail address.

An account with a second factor cannot be linked this way: the answer is `403`, and the user logs in with the password.
