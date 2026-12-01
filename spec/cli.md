# The command line

`hankoid` is Hanko's CLI (v3.1.0), rebuilt around Hanko's own command packages, with hankoid's commands added and a few of Hanko's replaced. Every other command (`migrate`, `isready`, `jwk`, `jwt`, `user`, `siwa`, `schema`, `cleanup`, `config`) is Hanko's, unchanged. Config is read as [config.md](config.md) describes.

```sh
hankoid serve all      [--config FILE] [--auth-meta FILE] [--no-frontend]
                       [--frontend-listen ADDR] [--frontend-admin URL] [--frontend-public URL]
hankoid serve frontend [--config FILE] [--frontend-listen ADDR] [--frontend-admin URL] [--frontend-public URL]
hankoid oidc genkey    [-o FILE]
hankoid oidc migrate   [--config FILE]
hankoid login URL      [--issuer URL] [--client ID] [--name NAME] [--credentials FILE]
hankoid cred get URL   [--credentials FILE]
hankoid logout URL     [--credentials FILE]
hankoid version
hankoid license
hankoid dev            # only in -tags dev builds
```

## Servers

**`serve all`** replaces Hanko's: it starts the public, admin, and management servers, as Hanko's does, and the frontend, unless `--no-frontend`.

**`serve frontend`** starts only the frontend (the sign-in page, the admin UI, the OIDC provider, device sign-in, and the gateway, as configured), proxying to an admin and public server that are already running. It reads only the `server`, `session.cookie`, `secrets.keys`, `oidc`, and `gateway` sections of the config, so it opens no database, unless `oidc.store` is `postgres`, when it also reads `database`.

The `--frontend-*` flags override the file and environment: `--frontend-listen` is the listen address, and `--frontend-admin` and `--frontend-public` are the URLs the frontend proxies to (with an optional path prefix). Without them, the URLs come from `server.admin.address` and `server.public.address`, dialing a blank or wildcard host as `127.0.0.1`.

## OIDC tools

**`oidc genkey`** prints a new RSA signing key as PEM, or writes it to `-o FILE` with mode 0600. Use it for `oidc.signing_key_file` or `OIDC_SIGNING_KEY`.

**`oidc migrate`** creates or updates the `hankoid` schema in Hanko's database ([storage.md](storage.md)), using the config's `database` section and Hanko's `DATABASE_*` variables. It prints `applied migration NNNN` for each migration it applies, or `hankoid schema is up to date`. The frontend does the same at startup with `oidc.store: postgres`, so this is for deployments that migrate as a separate step. `hankoid migrate up` migrates only Hanko's own tables.

## Device sign-in on a machine

These sign a machine in to a resource with device sign-in ([oidc.md](oidc.md#device-sign-in)) and hand out its tokens. They keep credentials in `--credentials`, else `$HANKOID_CREDENTIALS`, else `credentials.json` in `hankoid` under the user config directory (`~/.config/hankoid/credentials.json` on Linux).

**`login URL`** finds the issuer and the device client from the resource's RFC 9728 metadata, at `{scheme}://{host}/.well-known/oauth-protected-resource{path}` (its `authorization_servers` and `hankoid_device_client_id`), or takes them from `--issuer` and `--client`. It runs the device flow, printing the verification link and code on stderr, and waits for approval. `--name` is the device name shown on the approval page; the default is the hostname. It ends with `Signed in to RESOURCE.`

**`cred get URL`** is a credential helper in the shape of hyper9's: it prints `Authorization: Bearer TOKEN` on stdout and nothing else. It reuses the cached access token until 60 seconds before it expires, and otherwise refreshes it. When the caller was refused and passes the refusal on stdin, it refreshes even if the token hasn't expired. If there's no credential for URL, or the refresh is refused (the device was removed, or the refresh token expired or was replayed), it exits 1 with `hankoid: not signed in to URL; run: hankoid login URL` on stderr. Other failures exit 1 with the error.

**`logout URL`** removes the credential and revokes its refresh token at the issuer (RFC 7009), which removes the device. If the revocation fails, the credential is still gone and it exits 1. If there's no credential it says `Not signed in to URL.` and exits 0.

### The credentials file

One JSON object, written with mode 0600 through a temporary file, and read and written under a file lock, since refresh tokens rotate on every use:

```json
{
  "credentials": {
    "wss://files.example.com/9p/files": {
      "resource": "wss://files.example.com/9p/files",
      "issuer": "https://auth.example.com/oidc",
      "client_id": "hankfs",
      "token_endpoint": "https://auth.example.com/oidc/token",
      "revocation_endpoint": "https://auth.example.com/oidc/revoke",
      "refresh_token": "hkrt_…",
      "access_token": "…",
      "access_expiry": "2026-11-09T18:00:00Z"
    }
  }
}
```

Credentials are keyed by the resource's audience. A URL uses the credential whose audience is the URL itself or the longest path prefix of it. A refused refresh (`invalid_grant` or `unauthorized_client`) removes the credential.

## Other commands

- **`version`** prints the hankoid and Hanko versions. It replaces Hanko's, which reads a file the published module doesn't have.
- **`license`** prints the AGPLv3 text. The top-level help also names the license and the source URL.
- **`dev`** exists only in `-tags dev` builds, which also read the pages in `webui/` from disk with live reload.
