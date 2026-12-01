# Configuration

hankoid reads everything from the Hanko config file (`--config`, default `./config/config.yaml`), with environment variables overriding it. This page lists hankoid's keys, their defaults, and the variables that override them. How the OIDC provider, device sign-in and the gateway use them is in [oidc.md](oidc.md) and [gateway.md](gateway.md).

## The config file

Hanko ignores keys it doesn't know, so hankoid adds its own: `server.frontend` and the top-level `oidc` and `gateway`. Everything else is plain Hanko config.

```yaml
server:
  public:
    address: ":8000"                 # Hanko default
  admin:
    address: "127.0.0.1:8001"        # keep on loopback: Hanko's admin API has no authentication
  frontend:
    address: "127.0.0.1:8080"        # default when unset
    public_url: "https://auth.example.com"   # externally visible origin; default http://localhost:<port>
    admin_access:                    # who may use /admin; empty denies everyone
      users:
        - admin@example.com          # a verified email,
        - alice                      # a username,
        - 3c2ad943-586a-4adc-b633-29a00c8bdb56   # or a user ID
      organization: staff            # and/or members of a Hanko organization (ID or exact name)
      roles: [admin]                 #   optionally holding one of these role slugs
    trusted_proxies: [10.0.0.0/8]    # reverse proxies (IPs/CIDRs) whose X-Forwarded-For is believed
secrets:
  keys: ["<at least 32 random characters>"]   # Hanko's key; also seals OIDC codes
session:
  cookie:
    same_site: lax                   # needed for OIDC; Hanko's default is strict
    secure: true                     # Hanko default; false only for plain-http localhost
webauthn:
  relying_party:
    id: auth.example.com
    origins: [https://auth.example.com]   # must include public_url for passkeys on /signin
cors:
  allow_origins: [https://auth.example.com]   # the frontend's origin, for hanko-elements
oidc:
  clients: []                        # see below
```

- `public_url` is the origin users see. The OIDC issuer is derived from it (`{public_url}/oidc`), so it must be exactly what browsers and clients use. Plain `http` is only accepted for localhost.
- `server.frontend.admins` (a plain list) still works as an alias for `admin_access.users`.
- The frontend proxies to the public and admin addresses. A blank or wildcard host (`:8001`, `0.0.0.0:8001`) is dialed as `127.0.0.1`.
- The `--frontend-listen` / `--frontend-admin` / `--frontend-public` flags override the file and environment. The admin/public flags take full URLs, which may include a path prefix.

## `oidc` keys

The provider is enabled when `oidc.clients` is non-empty. Durations are Go durations (`60s`, `5m`, `720h`).

| Key | Default | Meaning |
|---|---|---|
| `signing_key_file`, `signing_key` | generated at startup | RSA signing key, as a PEM file (relative to the config file) or inline |
| `previous_signing_key_file` | | an older key still published in JWKS during rotation |
| `code_ttl`, `id_token_ttl`, `access_token_ttl` | `60s`, `5m`, `5m` | lifetimes |
| `store` | `memory` | `memory` or `postgres`; device sign-in and the gateway need `postgres` |
| `device.code_ttl`, `device.interval`, `device.max_auth_age` | `10m`, `5s`, `5m` | device code lifetime, polling interval, and how recent a sign-in must be to approve |
| `device.geo_header` | | a request header holding the client's location, shown on `/device` |
| `clients[]` | | the relying parties (below) |
| `resources[]` | | protected resources: `id`, `audience` (an `https` or `wss` URL), and `secret` or `secret_hash` |

Each client:

| Key | Default | Meaning |
|---|---|---|
| `id`, `name` | | client ID, and the name shown on `/signin` and `/device` |
| `secret`, `secret_hash` | | client secret, or its bcrypt hash; neither for `token_endpoint_auth_method: none` |
| `redirect_uris`, `post_logout_redirect_uris` | | exact-match lists |
| `scopes` | `[openid, email, profile]`, plus `offline_access` for device clients and `roles` with `roles_claim` | scopes it may ask for |
| `require_pkce` | `false` | refuse authorize requests without a `code_challenge` |
| `access` | required | `users`, `organization`, `roles`, or `any_user: true` |
| `roles_claim` | `false` | add `roles` from `access.organization` |
| `token_endpoint_auth_method` | secret | `none` for a public device client |
| `grant_types` | `[authorization_code]` | `authorization_code` and/or `device_code` |
| `resources` | | resource IDs its device tokens may be for |
| `refresh_token_idle_ttl`, `refresh_token_max_ttl` | `720h`, none | refresh token lifetimes for device clients |

## `gateway` keys

Each of `gateway.routes`:

| Key | Default | Meaning |
|---|---|---|
| `resource` | required | the `oidc.resources` entry whose tokens it accepts |
| `path` | the resource audience's path | where clients connect |
| `backend` | required | `tcp!host!port`, `unix!path`, `ws://…` or `wss://…` |
| `versions` | `[9P2000.L.Z, 9P2000.L, 9P2000.u, 9P2000]` | dialects clients may negotiate |
| `identity.uname`, `identity.uid`, `identity.aname` | `{username}`, none, none | what `Tattach` carries; `{username}` and `{user_id}` expand |
| `access` | | an extra access rule checked at every connection |
| `allow_rebind` | `false` | let `Trebind` through on routes with an `aname` |
| `max_msize`, `max_conns_per_user` | `1048576`, `16` | limits |
| `origins` | same origin only | extra browser origins (host patterns) allowed to connect |

## Environment variables

Environment variables override the file. Lists are comma-separated.

| Variable | Overrides |
|---|---|
| `SERVER_PUBLIC_ADDRESS`, `SERVER_ADMIN_ADDRESS`, `SERVER_FRONTEND_ADDRESS` | listen addresses |
| `SERVER_FRONTEND_PUBLIC_URL` | `server.frontend.public_url` |
| `SERVER_FRONTEND_ADMINS` | `admin_access.users` |
| `SERVER_FRONTEND_ADMIN_ACCESS_ORGANIZATION`, `SERVER_FRONTEND_ADMIN_ACCESS_ROLES` | `admin_access.organization`, `.roles` |
| `SERVER_FRONTEND_TRUSTED_PROXIES` | `server.frontend.trusted_proxies` |
| `SESSION_COOKIE_SAME_SITE`, `SESSION_COOKIE_SECURE` | `session.cookie.same_site`, `.secure` |
| `SECRETS_KEYS` | `secrets.keys` |
| `OIDC_SIGNING_KEY` | `oidc.signing_key` (PEM) |
| `OIDC_STORE` | `oidc.store` (`memory` or `postgres`) |
| `OIDC_CLIENTS_<ID>_SECRET` | a client's `secret` (`<ID>` uppercased, non-alphanumerics as `_`) |
| `OIDC_CLIENTS_<ID>_ACCESS_USERS` | a client's `access.users` |
| `OIDC_RESOURCES_<ID>_SECRET` | a resource's `secret` |
| `DATABASE_*` (e.g. `DATABASE_URL`, `DATABASE_PASSWORD`) | Hanko's `database` section, which the frontend reads only with `oidc.store: postgres` |
| `HANKO_ADMIN_TOKEN` | bearer token the frontend sends to the admin API (not in the file) |
| `HANKOID_CREDENTIALS` | where `hankoid login` keeps credentials (not in the file; see [cli.md](cli.md)) |

Hanko's own settings follow the same scheme (e.g. `DATABASE_PASSWORD`, `EMAIL_DELIVERY_SMTP_HOST`).

## Client IP and reverse proxies

- The frontend takes the TCP peer as the client IP. If the peer is in `trusted_proxies`, it uses the right-most `X-Forwarded-For` address that isn't itself a trusted proxy.
- The OIDC rate limiter keys on this IP, and `/signin` shows it in faint grey text in the bottom-right corner, so you can check what the server sees.
- To find the right value: deploy, open `/signin`, and compare the IP shown with your real one. If it shows a proxy's address, add that proxy (or its range) and check again. Only trust proxies that clients can't bypass; otherwise they can forge `X-Forwarded-For`.
- **Platforms where the app is only reachable through the platform's proxy** (e.g. Cloudflare Containers, reached only via a Worker): have the proxy *overwrite* `X-Forwarded-For` with the real client IP (on Cloudflare, `CF-Connecting-IP`), and set `trusted_proxies: [0.0.0.0/0, "::/0"]`. Never use that on a host that's directly reachable.
