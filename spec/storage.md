# Stored state

With `oidc.store: memory`, the default, hankoid stores nothing: authorization codes are sealed blobs and used codes are remembered in memory ([oidc.md](oidc.md#state-and-restarts)). With `oidc.store: postgres`, it keeps its state in its own `hankoid` schema in Hanko's Postgres database. Device sign-in and the gateway need it. Hanko's migrations never touch this schema, and `DROP SCHEMA hankoid CASCADE` removes it without affecting Hanko.

## Conventions

- Secrets are stored only as hashes: authorization codes, device codes, refresh tokens, and tickets as SHA-256, and user codes as HMAC-SHA256 keyed from `secrets.keys`, since 34 bits of user code could be brute-forced from a plain hash.
- Hanko's user and session IDs are `text`, with no foreign keys into Hanko's tables.
- Expiry is checked against the provider's clock, not the database's.
- Only Postgres is supported. A `database.dialect` other than `postgres` is a startup error.

## Migrations

Migrations are the numbered SQL files in [oidc/migrations](../oidc/migrations), embedded in the binary. They're recorded in `hankoid.schema_migrations (version, applied_at)`.

The frontend applies pending migrations at startup with `oidc.store: postgres`, and `hankoid oidc migrate` does the same as a separate step. Both run every pending migration in one transaction under `pg_advisory_xact_lock`, so replicas starting together apply each once, a failure applies none, and it works through a transaction-mode connection pooler.

| Version | Adds |
|---|---|
| `0001` | `oidc_auth_codes` |
| `0002` | `oidc_device_grants`, `oidc_devices`, `oidc_refresh_tokens`, `gateway_tickets` |

The connection pool holds at most 4 connections.

## Tables

| Table | Row | Keyed by | Kept until |
|---|---|---|---|
| `oidc_auth_codes` | an authorization code: client, user, session, redirect URI, scope, nonce, PKCE challenge, `auth_time`, `used_at` | `code_hash` | an hour after it expires |
| `oidc_device_grants` | a device authorization: client, scope, resource, `status` (`pending`, `approved`, `denied`, `consumed`), the requester's IP, location, user agent, and device name, the approver's user, session, and IP, the polling interval | `device_code_hash`, and unique `user_code_hash` | an hour after it expires |
| `oidc_devices` | an approved device, as users see it: user, client, name, scope, when and where it was approved and last used, `expires_at` (from `refresh_token_max_ttl`), `revoked_at` and `revoked_by` (`user`, `admin`, `reuse`, `access`, `logout`) | `id` (UUID, the tokens' `did`) | 30 days after it's revoked, or after it expires |
| `oidc_refresh_tokens` | a refresh token of a device; the current one has no `rotated_at` | `token_hash` | a day after it's rotated or expires; deleted with its device |
| `gateway_tickets` | a single-use WebSocket ticket: resource, user, device, client, username, `used_at` | `ticket_hash` | an hour after it expires |

The SQL is in the migrations. Every instance deletes rows past these limits every 10 minutes, so the sweep needs no coordination.
