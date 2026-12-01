---
slug: device-sign-in
title: Device sign-in for machines without a browser
status: implemented
created: 2026-11-09
authors: [progrium]
depends: [oidc-postgres-store]
areas: [oidc, device, cli, storage]
branch: [main]
---

# Proposal: Device sign-in for machines without a browser

## Abstract

Add RFC 8628 device authorization to the provider, so a headless client such as a 9P filesystem client can sign a user in once from another screen and then stay connected for days. That needs pending device grants, a device record per approval, and rotating refresh tokens, all in the `hankoid` schema, so device sign-in requires `oidc.store: postgres`. Protected resources get a small contract (introspection, a revocations feed, and RFC 9728 metadata), and `hankoid login`, `hankoid cred get` and `hankoid logout` are the client side, in the shape of hyper9's credential helpers.

## Background

The [oidc-provider](oidc-provider.md) is built for browser clients and keeps almost no state; [oidc-postgres-store](oidc-postgres-store.md) added the `hankoid` schema for authorization codes. These are the parts device sign-in touches:

| Area | Today | What device sign-in changes |
|---|---|---|
| Grants | `authorization_code` only | adds `device_code` and `refresh_token` |
| Client auth | every token request needs `client_secret_basic` or `_post` | device clients are usually public, so add `token_endpoint_auth_method: none` per client |
| Stored state | `CodeStore`, memory or Postgres | new tables in the same schema, migration `0002` |
| Session tie | codes and access tokens carry the Hanko `sid`; token and userinfo check it's alive | a device must outlive the browser session that approved it |
| Access tokens | `at+jwt`, `aud = {issuer}/userinfo`, 5 minutes | device tokens need an audience the 9P server accepts |
| Rate limits | per IP and per client, 10 burst at 1/s, `429 slow_down` | a per-client bucket breaks for a shared public client; polling needs RFC 8628's `slow_down` (400, +5 s) |
| Migrations | applied at startup under `pg_advisory_lock`, or by `hankoid oidc migrate` | the lock must work through a transaction-mode pooler |
| Pages | `/signin` and the admin-only `/admin` | adds `/device` and a signed-in user's `/account/devices` |

### How hyper9 would use it

In hyper9's credential-helper design (0119), h9 never holds a token. Before every WebSocket handshake (the root, each mount, and every dotl `Trebind` reconnect) it runs a host command, `COMMAND get URL`, and sends the `Name: value` headers it prints. That fixes who holds what:

| Piece | Role |
|---|---|
| A login command (`hankoid login`) | Runs the device flow once, interactively, before h9 starts. 0119 rules the flow out of the helper itself: the helper has a 30-second timeout, and a device login takes minutes. |
| The credential helper (`hankoid cred get`) | Holds the refresh token on the host. On `get`, prints `Authorization: Bearer <access token>`, refreshing first if the cached token is near expiry. |
| h9 | Calls the helper per handshake and never sees the refresh token. The guest sees nothing. |
| The protected 9P server | Checks the access token once, at the handshake, and closes sockets when a device is revoked. |

What this changes:

- The "device" is a host machine's helper login, not the mounted container. A restart of the server container costs nothing: dotl reconnects, the helper refreshes if needed, and the new handshake carries a fresh token. The login command sends the hostname as `device_name`.
- Concurrent reconnects are the main hazard for rotation. When a server restarts, every mount on a host reconnects at once and runs the helper in parallel. Several helpers presenting the same refresh token would look like theft and revoke the device. So the helper refreshes under a file lock and caches the access token until about 60 s before expiry, and the server allows a short reuse grace.
- The 401 retry is the refresh signal. 0119 reruns the helper with the refusal on stdin, so the helper drops its cached token and refreshes. If the refresh gets `invalid_grant`, the helper exits nonzero with "run login again".
- Tokens are only checked at the handshake, so without an explicit close a revoked device keeps its live mounts until the socket drops.
- Each device access token carries one resource's audience, and the resource rejects any other, so a token sent to the wrong host is useless there.
- A browser WebSocket can't set headers, so browsers need single-use tickets.

## Proposal

### Storage

Migration `0002_oidc_devices.sql`, following `0001`'s conventions: secrets stored only as hashes, Hanko IDs as `text` with no foreign keys into Hanko's tables, and expiry checked against the provider's clock. A `DeviceStore` sits next to `CodeStore`, with only a Postgres implementation, and startup refuses a device client when `oidc.store` is `memory`.

```sql
-- Pending and decided device authorizations (RFC 8628 §3.2). Rows live minutes.
CREATE TABLE hankoid.oidc_device_grants (
  device_code_hash bytea PRIMARY KEY,            -- sha256(device_code)
  user_code_hash   bytea NOT NULL UNIQUE,        -- HMAC-SHA256(normalized user_code), key from secrets.keys
  client_id        text NOT NULL,
  scope            text NOT NULL,
  status           text NOT NULL DEFAULT 'pending', -- pending | approved | denied | consumed
  requester_ip     text NOT NULL,
  requester_ua     text,
  device_name      text,
  user_id          text,                         -- set on approve
  approved_session text,                         -- the Hanko session that approved it, for audit
  auth_time        timestamptz,
  interval_s       integer NOT NULL,             -- grows by 5 on each slow_down
  last_polled_at   timestamptz,
  approver_ip      text,
  expires_at       timestamptz NOT NULL,
  decided_at       timestamptz
);

-- One row per approved device. This is what the user sees and revokes.
CREATE TABLE hankoid.oidc_devices (
  id uuid PRIMARY KEY, user_id text NOT NULL, client_id text NOT NULL, name text NOT NULL,
  scope text NOT NULL, auth_time timestamptz NOT NULL, created_at timestamptz NOT NULL,
  created_ip text NOT NULL, last_used_at timestamptz NOT NULL, last_used_ip text,
  expires_at timestamptz,                        -- absolute lifetime, if configured
  revoked_at timestamptz, revoked_by text        -- user | admin | reuse | access
);

-- Rotating refresh tokens. Only the current token of a device is valid.
CREATE TABLE hankoid.oidc_refresh_tokens (
  token_hash bytea PRIMARY KEY,                  -- sha256(token)
  device_id  uuid NOT NULL REFERENCES hankoid.oidc_devices(id) ON DELETE CASCADE,
  issued_at  timestamptz NOT NULL,
  expires_at timestamptz NOT NULL,               -- idle lifetime from issue
  rotated_at timestamptz                         -- set atomically when exchanged
);
```

- User codes are HMACed, not hashed: an 8-letter code from 20 consonants is about 34 bits, so a plain hash from a leaked table could be brute-forced offline. The key is derived by HKDF from `secrets.keys`. Device codes and refresh tokens are 256-bit random, so SHA-256 is enough.
- A user code collision retries with a fresh code.
- The existing 10-minute cleanup also deletes expired grants, rotated or expired refresh tokens older than a day, and devices revoked more than 30 days ago.

**Poolers and managed Postgres.** hankoid targets generic Postgres, and MySQL is out of scope. Behind a transaction-mode pooler (PgBouncer, RDS Proxy, Supavisor, most managed offerings):

- Migrations take `pg_advisory_xact_lock` inside one transaction, since a session-level lock can be taken and released on different server connections.
- If pgx's cached prepared statements fail through a pooler, `default_query_exec_mode=exec` in the DSN avoids them.
- Nothing needs `LISTEN/NOTIFY`: cross-instance revocation polls.
- Connections should use `database.url` with `sslmode=verify-full`.

### Device clients

A client opts in per client:

```yaml
oidc:
  store: postgres
  clients:
    - id: hankfs
      name: Hank filesystem
      token_endpoint_auth_method: none   # public client, no secret
      grant_types: [device_code]         # default stays [authorization_code]
      scopes: [openid, profile, offline_access]
      resources: [files]
      refresh_token_idle_ttl: 720h       # 30 days
      refresh_token_max_ttl: 0           # no absolute limit
      access: {organization: staff}
```

`none` is allowed only with `grant_types: [device_code]`, since a public browser client would need PKCE rules hankoid doesn't have. Any device client requires `store: postgres`.

### `POST /oidc/device_authorization`

- Authenticates the client (its secret, or just `client_id` for `none`); the client must list `device_code`.
- Rate limited per IP, 10 a minute, separate from the token bucket.
- Filters `scope` the way authorize does; `openid` is required.
- Inserts a grant: a 32-byte `device_code`, an 8-character `user_code`, `expires_in` 600 s, `interval` 5 s, and the caller's IP (through `trusted_proxies`), user agent, and an optional `device_name`.
- Returns `device_code`, `user_code` (as `BCDF-GHJK`), `verification_uri` (`{public_url}/device`), `verification_uri_complete`, `expires_in` and `interval`.

### `/device`

- Without a Hanko session, or with one older than 5 minutes, it redirects to `/signin?fresh=1` with the same `min_auth_time` guard authorize uses: approving a long-lived device always takes a fresh passkey ceremony.
- With a session, it shows a code form. `?user_code=` only pre-fills it; following a link approves nothing.
- Looking up a code normalizes it (uppercase, strips `-` and spaces), finds it by HMAC, and shows the confirm screen. Wrong codes count against per-session and per-IP limits.
- Confirming needs a same-origin request and a double-submit token, like logout. Approve checks the client's access rule, then moves the grant from `pending` to `approved` atomically.
- The page ends with "Return to your device" and never shows tokens.

### The device code grant

`grant_type=urn:ietf:params:oauth:grant-type:device_code`, in one transaction with `SELECT … FOR UPDATE` on the grant:

| Grant state | Response |
|---|---|
| polled sooner than its interval | 400 `slow_down`, and the interval grows by 5 s |
| pending | 400 `authorization_pending` |
| denied | 400 `access_denied` |
| expired | 400 `expired_token` |
| consumed, or unknown | 400 `invalid_grant` |
| approved | mark it consumed, create the device and its first refresh token, return tokens |

Success returns `access_token`, `token_type`, `expires_in`, `id_token` (for `openid`), `scope`, and `refresh_token` when `offline_access` was granted. The user and the access rule are re-checked as for the code grant.
The per-client bucket doesn't apply to public clients, since every device shares one `client_id` and anyone could exhaust it. Discovery adds `device_authorization_endpoint`, the two grant types, `none`, and `offline_access`.

### Refresh tokens

Issued only to clients whose grant types include `device_code`, and only with `offline_access`. 32 random bytes, base64url, with an `hkrt_` prefix so secret scanners can spot leaks. Only the SHA-256 is stored, and a device has one current token.

`grant_type=refresh_token`, in one transaction with `SELECT … FOR UPDATE` on the token and its device:

- An unknown or expired token, a revoked device, or a device past its absolute lifetime: `invalid_grant`.
- The user is re-checked. A deleted user, or one who no longer passes the client's access rule, gets `invalid_grant`, and the device is revoked with `revoked_by = 'access'`.
- A token not yet rotated: rotate it, insert its successor (idle expiry `now + refresh_token_idle_ttl`), update the device's last use, and return new tokens. A narrower scope may be asked for; a wider one is `invalid_scope`.
- A token rotated within the last 30 seconds: a concurrent refresh, not theft. Replace the outstanding successor, so the newest caller wins.
- A token rotated more than 30 seconds ago: reuse (RFC 9700 §4.14.2). Revoke the device with `revoked_by = 'reuse'`, close its sockets, and return `invalid_grant`.

Access tokens stay at 5 minutes. Refresh tokens have a sliding idle lifetime, 30 days by default, and an optional absolute `refresh_token_max_ttl`, off by default.
Device tokens aren't tied to the Hanko browser session: they carry `did`, the device ID, instead of `sid`, and userinfo and resources check the device where they'd otherwise check the session. Signing out of the browser doesn't sign out devices.
Device access tokens carry `aud` for the resource (RFC 8707's `resource`, one audience per token), `did`, `client_id`, `scope` and `preferred_username`.

### Phishing and abuse

The real attack is device-code phishing: an attacker starts a flow and gets a victim to approve the attacker's device. Passkeys don't stop it, because the victim really is on the right site; the defences are friction and context at approval.

- **User codes:** 8 characters from RFC 8628's 20 consonants `BCDFGHJKLMNPQRSTVWXZ`, shown as `BCDF-GHJK`: about 34 bits, no words, easy to read aloud. Case and `-` are ignored, a character outside the alphabet is rejected before any lookup, and codes expire after 10 minutes.
- **Limits:** 5 wrong codes per session per 10 minutes, 20 per IP per hour, 10 device authorizations per IP per minute, and the per-grant polling interval. They're in memory, so N replicas allow N times as much, which 34 bits over 10 minutes makes acceptable.
- **The confirm screen** shows the configured client name (never anything the requester sent); the code, with "check that this matches the code on your device"; where the request came from (IP, approximate location, how long ago) next to the approver's own, with a warning when they differ; the requester's `device_name` and user agent, labelled as what the device calls itself; what it gets, in plain words; and Deny as the default button.
- **Location** comes from an optional request header named by `oidc.device.geo_header`, such as one a load balancer adds; without it only IPs are shown.
- Approval needs a passkey sign-in from the last 5 minutes, a grant can be approved once, the access rule applies at approval and every refresh, and every approval is logged with both IPs.

### Devices and revocation

Revoking a device sets `revoked_at`, deletes its refresh tokens, and closes its connections. The access token it holds still verifies locally for up to 5 minutes, so resources also check the device at each handshake.

- **Your devices** at `/account/devices`, behind a plain Hanko session: one row per device (name, client, approved and last used, with dates and IPs) with Remove, and Remove all. JSON at `/account/api/devices`, same-origin checked; a user only ever sees their own.
- **Admins** get the same list per user.
- **Closing live connections:** a revoke calls a hook in process, and other instances and other servers poll a revocations feed every 10 seconds.

### The contract for protected resources

Each protected server is registered as a resource, and a device client lists which resources it may get tokens for:

```yaml
oidc:
  resources:
    - id: files
      audience: wss://files.example.com/9p/files   # aud in its access tokens
      secret: ...                                  # for introspection and the revocations feed
```

A protected server:

- verifies the bearer JWT against the provider's JWKS (signature, `iss`, its own `aud`, `exp`, `typ: at+jwt`);
- checks the device is live with `POST /oidc/introspect` (RFC 7662), authenticated as the resource; a revoked device is `active: false`;
- refuses with 401 and `WWW-Authenticate: Bearer error="invalid_token", resource_metadata="…"`, whose RFC 9728 URL lets a helper find the issuer from the 401 alone;
- optionally closes connections of revoked devices by polling `GET /oidc/revocations?since=<cursor>`.

The provider gains `/oidc/introspect`, `/oidc/revocations`, `/oidc/revoke` (RFC 7009), and `/.well-known/oauth-protected-resource/<path>` for resources on its own host, naming the device client in a `hankoid_device_client_id` field.

### Login and helper commands

These work with any server that meets the contract:

- `hankoid login URL` reads the resource metadata for URL, finds the issuer and its device client, runs the device flow, and saves the issuer, client, resource and refresh token in `~/.config/hankoid/credentials.json`, mode 0600.
- `hankoid cred get URL` is the 0119 helper: it prints `Authorization: Bearer …`, caches the access token until 60 seconds before expiry, and refreshes under a file lock. A refusal on stdin means refresh now; `invalid_grant` exits 1 with "run hankoid login URL again".
- `hankoid logout URL` revokes the refresh token and deletes the saved login.

```sh
hankoid login wss://files.example.com/9p/files
h9 --cred 'files.example.com=hankoid cred' --root wss://files.example.com/9p/files rc
```

## Rationale

- **Postgres only, no memory mode for devices.** Pending logins and refresh tokens must survive restarts and be shared by replicas; a memory mode would lose devices on every deploy.
- **Rotating refresh tokens, for device clients only.** Web clients sign in again when their own session ends, so they keep getting none. A mounted filesystem lives for days and reconnects after every server restart, so it needs a credential that outlives a 5-minute access token.
- **A 30-second reuse grace.** It trades a small theft window for not revoking devices when many mounts reconnect at once. Relying only on the helper's file lock fails if two hosts share a token file.
- **Devices aren't tied to browser sessions.** A browser session lasts hours and a device weeks; revoking devices is explicit.
- **Polling, not `LISTEN/NOTIFY`, for revocations.** Polling works through a transaction pooler, and 10 seconds is well inside the 5-minute gap it closes.
- **One audience per access token.** A helper matched by URL pattern sends its token to every matching host, so a token must be useless anywhere but its resource.

## Compatibility

Additive. Existing web clients keep the authorization-code flow without refresh tokens. New client keys (`token_endpoint_auth_method`, `grant_types`, `resources`, `refresh_token_idle_ttl`, `refresh_token_max_ttl`), `oidc.resources`, `oidc.device`, and `OIDC_RESOURCES_<ID>_SECRET`; new routes `/device`, `/account/devices`, `/account/api/devices`, `/admin/hankoid/devices`, `/oidc/device_authorization`, `/oidc/introspect`, `/oidc/revocations`, `/oidc/revoke`, and `/.well-known/oauth-protected-resource/*`; new commands `login`, `cred get`, and `logout`; and migration `0002`.
Migrations switch to `pg_advisory_xact_lock`, which existing deployments pick up at their next start.
The token endpoint's `slow_down` for device polling is RFC 8628's 400, while the rate limiter's stays 429.

## Security

Device sign-in hands long-lived credentials to machines, so the risks are phishing at approval, stolen refresh tokens, and revoked devices that keep working.
Approval needs a fresh passkey sign-in and shows who's asking and from where; codes are rate limited, short lived, and stored only as an HMAC.
Refresh tokens are stored as hashes, rotate on every use, and a replay after the grace revokes the device. They're never sent to resources, which see only 5-minute, single-audience access tokens.
Revocation reaches live connections through the in-process hook or the feed, and introspection refuses a revoked device's tokens at the next handshake.
Resources authenticate with their own secrets for introspection and the feed, and only see their own audience's tokens as active.

## Done criteria

- [x] User codes use the consonant alphabet, normalize, and are found by HMAC: `TestUserCodes` in `oidc`.
- [x] A grant's lifecycle: pending, slow down, approve or deny, consume once, expire: `TestDeviceGrantLifecycle` in `oidc`.
- [x] Refresh tokens rotate, a replay within the grace is a concurrent refresh, and a late one revokes the device: `TestRefreshRotation` and `TestRefreshParallel` in `oidc`.
- [x] The revocations feed lists revoked devices, and tickets work once: `TestRevocationsAndTickets` in `oidc`.
- [x] The whole flow, from device authorization through `/device` to tokens and refresh: `TestDeviceFlow` in `oidc`.
- [x] Denial by the user, by the access rule, by expiry, and a stale sign-in: `TestDeviceDenials` in `oidc`.
- [x] Wrong-code limits, and the confirm POST's CSRF checks: `TestDeviceCodeEntryLimits` in `oidc`.
- [x] Public clients send no secret, web clients can't use the device grant, device clients can't use authorize, and userinfo stops once a device is revoked: `TestDeviceClientRules` in `oidc`.
- [x] Device client config and its validation, including `store: postgres`: `TestDeviceConfig` in `oidc`.
- [x] Introspection is active only for the resource's own audience and live devices: `TestIntrospectAndAuthenticate` in `oidc`.
- [x] Protected-resource metadata names the issuer and the device client: `TestResourceMetadata` in `oidc`.
- [x] Users see and remove their devices, and admins anyone's: `TestAccountDevices` and `TestAdminDevices` in `oidc`.
- [x] `hankoid login`, `cred get` and `logout` against a server that accepts only the newest token, a refused refresh, a denied login, and metadata URLs: `TestLoginTokenLogout`, `TestRefusedRefreshToken`, `TestLoginDenied` and `TestMetadataURL` in `credhelper`.
- [x] Migrations run concurrently under the transaction lock: `TestMigrateConcurrently` in `oidc`.

## Implementation

One PR, in this order, one commit per step where they don't share code:

1. Store and config: migration `0002`, `DeviceStore`, the client fields, `resources`, validation, and the transaction-scoped migration lock.
2. Device authorization and polling: the endpoint, the device code grant, public-client auth, per-grant `slow_down`, no per-client bucket for public clients, and discovery.
3. The `/device` page: the fresh-sign-in redirect, code entry and its limits, the confirm screen, and CSRF.
4. Refresh tokens: `offline_access`, rotation, the grace and reuse revocation, `did`, RFC 8707 `resource`, and userinfo checking the device.
5. Devices pages: `/account/devices`, the admin view, and the revocation hook.
6. The resource contract: introspection, the revocations feed, revoke, and protected-resource metadata.
7. `hankoid login`, `cred get`, and `logout`.
8. The built-in gateway, in [builtin-gateway](builtin-gateway.md).

Docs move with each step.

## Updates

### 2026-11-09: as built

Built in one PR; steps 2 to 4 share a commit because they share the token path. Differences from the design above:

- `/device` is one route: `GET /device` shows the form or the confirm screen, and `POST /device` looks a code up, approves, or denies. There's no `/device/confirm`.
- `/account/devices` is a server-rendered page with plain forms rather than a Mithril page, and `/account/api/devices` also takes `DELETE /account/api/devices/{id}`.
- The admin view is JSON only, `GET /admin/hankoid/devices?user_id=…` and `DELETE /admin/hankoid/devices/{id}` (with `X-Admin-UI: 1`), not a panel in the generated admin UI.
- Device access tokens carry one audience: the resource's, or `{issuer}/userinfo` for a client with no resources. They're refused at userinfo once the device is revoked.
- Grants also store the requested `resource`, the requester's location from `geo_header`, and `created_at`. `revoked_by` can also be `logout`, for a device signed out through `/oidc/revoke`.
- `device_authorization` takes an optional `resource` (default the client's only one), and `device_name` is cut to 64 characters.
- The prepared-statement fallback and an `sslmode` warning weren't built; nothing has needed them yet.
- Not built: email on a new device (Hanko sends hankoid's users' email, through its own templates).

### 2026-12-01: demo

A walkthrough and a scripted version, in [demo/README.md](../demo/README.md#sign-in-a-machine).

- **Walkthrough:** run hankoid with Postgres from `demo/hankoid.yaml`. `hankoid login ws://localhost:8080/9p/files` finds the issuer and client from the resource's metadata and prints a code. Approve it at `/device` in the browser. `hankoid cred get` prints a bearer token, and introspection with the resource's secret says it's active, for alice, with the device's `did`. Remove the device at `/account/devices`: introspection says inactive at once, and a forced refresh exits 1 with "not signed in". Signing in again and running `hankoid logout` removes the device from the machine's side.
- **Scripted:** `TestDeviceSignInDemo` in `demo`, which approves with the same form POST the confirm page makes.
