---
slug: oidc-postgres-store
title: Postgres storage for OIDC state
status: implemented
created: 2026-11-09
authors: [progrium]
depends: [oidc-provider]
areas: [oidc, storage]
branch: [main]
---

# Proposal: Postgres storage for OIDC state

## Abstract

Add an `oidc.store: postgres` setting, defaulting to `memory`, that keeps the provider's single-use authorization codes in a `hankoid` schema in Hanko's Postgres database, so the provider survives restarts and can run as several replicas. Codes become random handles for rows that are redeemed with one atomic update. Signing keys in Postgres are an optional later step.

## Background

The [oidc-provider](oidc-provider.md) keeps no state: codes are sealed blobs, replay protection is an in-memory set of used code IDs, rate limits are in-memory buckets, and the signing key is a file or generated at startup. That proposal sketched four tables in a `hankoid` schema (clients, auth codes, signing keys, access tokens) for when restarts or replicas need more; this proposal narrows that to what restart safety and replicas need.

| State | Where it lives | Restart | Several replicas |
|---|---|---|---|
| Authorization codes | Sealed AES-GCM blob, key derived by HKDF from `secrets.keys` | Survives | Works, since every replica shares `secrets.keys` |
| Used-code set (replay protection) | In-memory map, swept on each open | Lost; a code can be replayed within its 60s TTL | Per replica; a code can be redeemed once per replica |
| Signing key | `signing_key_file` / `OIDC_SIGNING_KEY`, else generated at startup | Survives if configured; a generated key is lost | Works if every replica gets the same file or variable |
| Rate-limit buckets | In-memory map | Reset | Per replica, so the effective limit is N times higher |
| Logout CSRF token | Double-submit cookie | Stateless | Stateless |

Only the used-code set breaks correctness across restarts and replicas; the others degrade gracefully or are already shareable.

Other facts that shape the design:

- `serve frontend` deliberately reads only `server`, `session.cookie`, `secrets.keys` and `oidc` from the config, and never opens the database. `serve all` does, through Hanko's `persistence.NewConnection`.
- Opening a code takes no `context.Context` today.
- `hankoid migrate up` is Hanko's pop/fizz migrator, which only knows Hanko's migrations, so hankoid's tables need their own path.
- `github.com/jackc/pgx/v5` is already in `go.mod` as an indirect dependency of Hanko, so a Postgres driver adds no new module.
- Hanko also supports MySQL; the `hankoid` schema is Postgres only.

## Proposal

Add a `CodeStore` interface to `oidc` with a memory implementation (today's behavior, unchanged) and a Postgres implementation, selected by `oidc.store`.

**Config.** New keys under `oidc`:

- `store: memory | postgres`, default `memory`, overridden by `OIDC_STORE`.
- With `postgres`, the frontend also reads Hanko's top-level `database` section (`host`, `port`, `user`, `password`, `database`, `url`, `dialect`) with Hanko's overrides (`DATABASE_PASSWORD`, `DATABASE_URL`, …). Startup fails if `dialect` isn't `postgres`.

**Interface:**

```go
type CodeStore interface {
    // Issue stores d and returns the code to send to the client.
    Issue(ctx context.Context, d codeData) (string, error)
    // Redeem returns d once; later calls, expired codes and unknown codes return errBadCode.
    Redeem(ctx context.Context, code string) (*codeData, error)
}
```

- The memory store is today's code type: seal on `Issue`, open plus the used set on `Redeem`.
- The Postgres store follows the sketch: the code is 32 random bytes (base64url), the row is keyed by `sha256(code)`, and the code itself is never stored. Codes become short opaque handles instead of sealed blobs.

**Schema**, in our own `hankoid` schema so Hanko's migrations never touch it:

```sql
CREATE SCHEMA IF NOT EXISTS hankoid;

CREATE TABLE IF NOT EXISTS hankoid.schema_migrations (
  version    integer PRIMARY KEY,
  applied_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS hankoid.oidc_auth_codes (
  code_hash      bytea PRIMARY KEY,
  client_id      text NOT NULL,
  user_id        uuid NOT NULL,
  session_id     uuid NOT NULL,
  redirect_uri   text NOT NULL,
  scope          text NOT NULL,
  nonce          text,
  code_challenge text,
  auth_time      timestamptz NOT NULL,
  expires_at     timestamptz NOT NULL,
  used_at        timestamptz
);
CREATE INDEX IF NOT EXISTS oidc_auth_codes_expires_at ON hankoid.oidc_auth_codes (expires_at);
```

**Redeem is one atomic statement**, so two replicas racing on the same code can't both win:

```sql
UPDATE hankoid.oidc_auth_codes
   SET used_at = now()
 WHERE code_hash = $1 AND used_at IS NULL AND expires_at > now()
RETURNING client_id, user_id, session_id, redirect_uri, scope, nonce, code_challenge, auth_time, expires_at;
```

No row means `errBadCode`. Expiry uses the database clock, so replica clock skew doesn't matter.

**Connection.** `pgxpool` from `github.com/jackc/pgx/v5` directly, promoted to a direct dependency, with at most 4 connections. No ORM; the store is a handful of statements.

**Migrations.** Numbered SQL files embedded from `oidc/migrations/`. They're applied at frontend startup with `store: postgres`, under `pg_advisory_lock` so replicas starting together don't race, and by a new `hankoid oidc migrate` for deployments that migrate as a separate step.

**Cleanup.** A goroutine deletes rows that expired more than an hour ago, every 10 minutes. It's idempotent, so running it on every replica is harmless. Used rows are kept until then, which keeps replay detection for a code's whole life.

**Errors.** A database failure is not a bad code. `Redeem` returns a distinct error, and `/oidc/token` answers 500 `server_error` instead of `invalid_grant`. At authorize, an `Issue` failure redirects with `error=temporarily_unavailable`.

**Out of scope:** `oidc_clients` (clients managed in the admin UI), `oidc_access_tokens` (revocation), and shared rate limits. Per-replica rate limits stay as they are, and are documented.

## Rationale

- **Handles rather than sealed blobs plus a used-`jti` table.** Storing only used `jti` values (`INSERT … ON CONFLICT DO NOTHING`) is less code, but leaves code contents in URLs and ties codes to `secrets.keys`. Full rows behind random handles follow the original sketch and keep nothing sensitive in the URL.
- **Migrate at startup and by command.** Startup migration keeps the common case to one setting; the command serves deployments that never run DDL at startup.
- **A database dependency in `serve frontend`.** It's opt-in. With `postgres`, a database outage breaks OIDC sign-ins as well as Hanko's, which is the cost of replica safety.
- **Codes only.** Signing keys already work with replicas through a shared file or `OIDC_SIGNING_KEY`, so moving them is optional (step 5). Shared rate limits would add a write per request.
- **Postgres only.** MySQL Hanko deployments can't use `store: postgres`; startup refuses that config with a clear error.

## Compatibility

`memory` stays the default, so nothing changes for existing deployments. Switching to `postgres` invalidates at most the codes issued in the previous 60 seconds, which clients see as one failed sign-in; switching back is as cheap, and the `hankoid` schema can be dropped without affecting Hanko.
`serve frontend` reads `database` when `oidc.store` is `postgres`. New: `OIDC_STORE` and `hankoid oidc migrate`.

## Security

Codes, which are bearer secrets for a minute, move into the database, where only their SHA-256 is stored, so a database dump can't redeem them. Redemption is atomic, which closes the replay window a restart or a second replica left open.

## Done criteria

- [x] Issue then redeem works once; a second redeem, expired, unknown and tampered codes fail, for both stores: `TestCodeStoreContract` in `oidc`.
- [x] 20 goroutines redeem one code and exactly one wins: `TestCodeStoreRace` in `oidc`.
- [x] Two providers on one database: a code redeemed on one is refused on either: `TestPostgresReplicas` in `oidc`.
- [x] The end-to-end sign-in and the token errors pass with both stores: `TestEndToEnd` and `TestTokenErrors` in `oidc`.
- [x] With the pool closed, the token endpoint answers 500 `server_error`: `TestPostgresUnavailable` in `oidc`.
- [x] Expired rows are swept: `TestPostgresCleanup` in `oidc`.
- [x] Migrating twice is a no-op, and two migrators started together both succeed: `TestMigrateConcurrently` in `oidc`.
- [x] The `database` section and `DATABASE_*` variables become a DSN, and other dialects are refused: `TestDatabaseURL` and `TestStoreConfig` in `oidc`.

## Implementation

1. Refactor codes behind `CodeStore`, with a context, and split database errors from `errBadCode`, with no behavior change.
2. Config and connection: `oidc.store`, the `database` section as a DSN, a pool opened only with `postgres` and pinged at startup, and the `serve frontend` help text.
3. The Postgres store and migrations: `0001_oidc_auth_codes.sql`, a small migrator, `Issue`, `Redeem`, the cleanup goroutine, and `hankoid oidc migrate`.
4. Docs and dev setup: both stores in the docs, and `store: postgres` in `deploy/config.yaml` and the config `./dev` writes.
5. Optional: signing keys in an `oidc_keys` table, encrypted with a key derived from `secrets.keys`, generated once under an advisory lock, with `hankoid oidc rotate-key`.

## Updates

### 2026-11-09: as built

Built in one PR, steps 1 to 4. Differences from the design above:

- `user_id` and `session_id` are `text`, not `uuid`, so nothing depends on the type of Hanko's IDs, and `session_id` is nullable.
- Expiry is checked against the provider's clock, like the memory store, rather than the database's.
- `./dev` turns the Postgres store on by default.
- Step 5, signing keys in Postgres, wasn't built. Key files and `OIDC_SIGNING_KEY` cover replicas; a key table would be a new proposal.

### 2026-11-09: the migration lock

[device-sign-in](device-sign-in.md) changed migrations to run in one transaction under `pg_advisory_xact_lock`, since a session-level lock isn't safe through a transaction-mode connection pooler.

### 2026-12-01: demo

A walkthrough and a scripted version, in [demo/README.md](../demo/README.md#two-instances-one-code).

- **Walkthrough:** run a second `serve frontend` on the same config and database, and point `demo/rp` at it with `-token-endpoint`, so the browser signs in at one instance and the code is redeemed at the other. The app then replays the code at both, and both answer `invalid_grant`. `psql` shows the code's row in `hankoid.oidc_auth_codes` with `used_at` set.
- **Scripted:** `TestOIDCPostgresStoreDemo` in `demo`.
