---
slug: wanix-linking
title: Linking self-hosted Wanix servers to wanix.io
status: draft
created: 2026-11-28
authors: [progrium]
depends: [device-sign-in]
areas: [oidc, device, federation]
branch: []
---

# Proposal: Linking self-hosted Wanix servers to wanix.io

## Abstract

Treat each self-hosted Wanix server as an OAuth client of wanix.io, owned by one wanix.io account, and link it with hankoid's device sign-in. That one link gives the server a signing key it can prove it holds, a leased `<name>.wanix.link` subdomain served through an outbound reverse tunnel, and delegated, scoped tokens for the owner's wanix.io files. Linked servers can also let people sign in with their wanix.io accounts. In hankoid this means key registration during device authorization, `private_key_jwt` client authentication, sender-constrained refresh tokens, a consent screen with scopes, and hankoid acting as a relying party to an upstream provider.

## Background

A Wanix server includes hankoid for auth. There will be a public cloud version at wanix.io, and people can run their own. Linking them should let someone with a wanix.io account get a `wanix.link` subdomain that forwards to their own server, and reach their wanix.io files from it.
Everything on the self-hosted side ships as one `wanix` binary: the Wanix server, hankoid, the dotfs file server, the tunnel client, and the dotfs sync and mount clients, as Go packages. Proposed commands are `wanix serve`, `wanix link` and `wanix unlink`, `wanix mount <root> <dir>`, and `wanix sync <root> <dir>`.
hankoid already has what linking builds on: device sign-in ([device-sign-in](device-sign-in.md)), rotating refresh tokens bound to a device, resources with one audience per token, introspection, and revocation (RFC 7009).

Goals:

- Link a self-hosted server to a wanix.io account in one command plus one browser approval, with no port forwarding or DNS setup.
- Reach the server at `https://<name>.wanix.link` from anywhere, even behind NAT.
- Let the server read and write the owner's wanix.io files, with scopes the owner picks and can revoke.
- Optionally let people sign in to a self-hosted server with their wanix.io account.

Non-goals for the first version: federating files between two self-hosted servers, custom domains, and end-to-end TLS through the tunnel.

## Proposal

### Trust model

wanix.io is the root of trust: it owns accounts, files, and the `wanix.link` namespace. A self-hosted server is trusted only as far as its owner authorized it, and only for the scopes granted.

| Actor | Holds | Trusts |
|---|---|---|
| wanix.io (hankoid, the file API, the tunnel edge) | Accounts, files, the subdomain registry, linked-server records | A linked server's public key, within its granted scopes |
| A self-hosted Wanix server (its own hankoid) | Its private key, its local users, refresh tokens from wanix.io | wanix.io as an upstream identity provider and file host |
| The owner (a wanix.io account) | Approves the link, picks scopes, can revoke | Both |
| Other users of the self-hosted server | Local accounts, or wanix.io accounts signed in through federation | The server, for what they consent to |

Two hankoid instances meet in two directions. Upward, the self-hosted server is an OAuth client of wanix.io's hankoid. Downward, the self-hosted hankoid treats wanix.io as an upstream OIDC provider for sign-in. Neither trusts tokens the other minted for its own users. Every connection starts from the self-hosted server, so it needs no open ports.

### Linking

Linking reuses device authorization, with one addition: the server registers a public key in the same step, so it never holds a shared client secret.

1. The admin runs `wanix link` (or clicks Link in the server's admin UI). The server generates an Ed25519 keypair and keeps the private key on disk.
2. The server calls wanix.io's device authorization endpoint with a well-known public client ID (`wanix-server`), the requested scopes, its public key as a JWK, and a requested subdomain.
3. wanix.io returns a user code and `https://wanix.io/link`; the CLI prints both and a QR code.
4. The owner signs in on wanix.io, sees the server's name, requested subdomain and scopes, and approves. They can untick scopes or change the subdomain.
5. On approval, wanix.io creates a linked-server record: a new confidential client bound to that public key, owned by the approving account, with the subdomain lease attached.
6. The server's next poll returns the new client ID, an access token and a refresh token for the owner, and the assigned subdomain.
7. From then on the server authenticates as itself with `private_key_jwt` (the client credentials grant) for tunnel tokens, and with its refresh token for the owner's files.

The link is visible on both sides: under Linked servers in wanix.io's account settings, and in the self-hosted admin UI with an Unlink button.

### Signing in with wanix.io

Once linked, the self-hosted hankoid can offer "Sign in with wanix.io" with the same client ID, running an authorization code flow with PKCE against wanix.io.

- Local identity is keyed by the ID token's (`iss`, `sub`), never by email, so a wanix.io user maps to exactly one local account.
- The owner's wanix.io account maps to the server's admin.
- The admin picks who may sign in: the owner only (default), an allowlist of wanix.io accounts, or anyone with one.
- A user who also consents to `files:*` scopes has their refresh token stored, so each person reaches only their own wanix.io files.

Acting as a relying party to an upstream provider is the main new capability on the self-hosted side, and worth building generically, so GitHub or Google upstreams come too.

### Subdomains and forwarding

An outbound reverse tunnel from the server to a `wanix.link` edge, with TLS terminated at the edge on a wildcard certificate. It works behind NAT and on laptops, needs no DNS per server, and lets the edge enforce limits.

- The server gets a short-lived access token with scope `tunnel:<name>` through client credentials, then opens one long-lived connection to `tunnel.wanix.link` (WebSocket or HTTP/2, multiplexed).
- The edge checks the token, binds `<name>.wanix.link` to that connection, and forwards each request as a new stream. WebSockets and streaming pass through.
- The edge adds `X-Forwarded-*` headers and a signed header naming the edge, so the server can refuse requests that didn't come through its own tunnel.
- The newest connection wins on reconnect; several edges share a small registry of which edge holds which name.
- Names are leased to a linked server. Unlinking frees a name after a grace period (30 days suggested), so it can't be grabbed to phish the old owner's users. Some names are reserved, names per account are capped, and `wanix.link` goes on the Public Suffix List so one subdomain can't set cookies for another.

SNI passthrough or DNS-only modes can come later for people who don't want the edge to see plaintext.

### File access

The server reaches wanix.io files with ordinary access tokens, issued per user from refresh tokens, limited by scope and audience.

| Scope | Grants |
|---|---|
| `files:read`, `files:write` | Read, or change, all of the user's files |
| `files:read:<root>`, `files:write:<root>` | The same, for one root |
| `tunnel:<name>` | Holding the named subdomain (a server credential, not per user) |
| `openid profile` | Signing in to the self-hosted server |

- Tokens carry `aud` = the wanix.io file API (RFC 8707), so a file token can't open a tunnel, or the reverse.
- Access tokens live about 10 minutes. Refresh tokens rotate on every use, and reuse revokes the grant.
- Refresh tokens are sender-constrained: a refresh only works with a `private_key_jwt` assertion from the server's key, so a stolen dump of them is useless. DPoP-bound access tokens are a later step.
- The server never uses one user's token for another's request.

Both sides speak the dotfs protocol: self-hosted embeds the Go reference server, and wanix.io runs a dotfs server on Durable Objects and R2 that passes the same conformance suite. dotfs's `server.Tokens` interface takes hankoid access tokens, with scopes mapped onto roots, and read-only scopes refuse writes. Cloud files on a self-hosted server are `wanix mount` or `wanix sync` pointed at wanix.io with the owner's token. wanix.io encrypts each stored object with a per-user key it manages, and names objects by an HMAC of their hash, so a leaked bucket listing reveals nothing; self-hosted relies on ZeroFS or disk encryption.

Revocation: the owner can revoke one user's grant or unlink the server. Unlinking deletes the client, revokes every refresh token issued to it, drops the tunnel, and starts the subdomain's grace period. The server can also unlink itself through RFC 7009.

### hankoid changes

Both sides run the same code, so these are one list:

- Device authorization takes a public JWK and a requested subdomain, and approval mints a confidential client bound to that key.
- Client authentication with `private_key_jwt` against a per-client stored JWKS, and the client credentials grant.
- Refresh tokens bound to client authentication, so a refresh needs the client's key.
- A consent screen that lists scopes with checkboxes, and a Linked servers page in account settings.
- Clients stored in the database, not only config (`oidc_clients`, sketched in [oidc-provider](oidc-provider.md)), with a cascading unlink.
- hankoid as a relying party to an upstream OIDC provider, mapping (`iss`, `sub`) to a local Hanko user.

New tables on wanix.io, in the `hankoid` schema:

| Table | Key columns |
|---|---|
| `linked_servers` | `id`, `owner_user_id`, `client_id`, `jwks`, `display_name`, `created_at`, `last_seen_at`, `revoked_at` |
| `subdomains` | `name`, `linked_server_id`, `state` (active, grace, reserved), `released_at` |
| `grants` | `id`, `client_id`, `user_id`, `scopes`, `refresh_token_hash`, `family_id`, `rotated_at`, `revoked_at` |

On wanix.io only: the tunnel edge, the subdomain registry, and the file API accepting hankoid tokens.

## Rationale

- **The device flow for linking.** It already exists, works from a headless server, and puts the approval on a screen where the owner is signed in with a passkey.
- **A registered key rather than a client secret.** The server proves possession without wanix.io ever handing it a secret, and sender-constrained refresh tokens follow from it.
- **A reverse tunnel with edge TLS.** It's the only option that works behind NAT with no per-server setup; SNI passthrough keeps the edge blind but needs a certificate on every server, and DNS-only needs a public IP and an open port.
- **The dotfs protocol rather than one storage engine.** dotfs's reference store keeps plain files on one local filesystem, which Workers and sleeping Containers can't provide; matching the protocol, checked by the conformance suite, is what lets either server serve either client.

## Compatibility

Additive for hankoid: new client authentication methods, grant types, and stored clients, a consent screen, and upstream sign-in, all opt in. Existing config-defined clients and device clients keep working.

## Security

- **Phishing on `wanix.link`:** reserved names, a per-account cap, an abuse link on an edge-served page, and suspending a name at the edge in one step.
- **A compromised server** reaches only the files of users who granted it, within their scopes; root-scoped grants and short access tokens limit the damage, and unlinking cuts it off at once.
- **Stolen refresh tokens** are useless without the server's private key, and rotation with reuse detection catches a copy in use.
- **Spoofed requests:** the server trusts forwarded headers only with the edge's signature, and can refuse direct traffic in tunnel mode.
- **The edge sees plaintext** in the first version, which the docs state plainly; SNI passthrough removes it later.
- **Device-code phishing:** the approval page shows the server's name, requested subdomain and scopes, and codes expire in 10 minutes.

## Done criteria

- [ ] `wanix link` against a local wanix.io links a server with one approval, and the server then gets tunnel tokens with `private_key_jwt`.
- [ ] A refresh without the server's key assertion is refused.
- [ ] Unlinking revokes every token issued to the server and frees its subdomain after the grace period.
- [ ] A user signs in to a self-hosted server with a wanix.io account and maps to one local user by (`iss`, `sub`).
- [ ] A demo in [demo/README.md](../demo/README.md), with a scripted version, `TestWanixLinkingDemo` in `demo`, that plays the browser with an HTTP client like the other demos there. Two hankoids on one machine, each with its own Postgres database: a local wanix.io on `http://wanix.localhost:8080` with its tunnel edge serving `*.wanix.localhost:8443` (`.localhost` names resolve to loopback, so no DNS setup), and a self-hosted `wanix serve` on `http://localhost:8090` that opens no port to the edge.
  1. `wanix link --name alice-home` prints a code and `http://wanix.localhost:8080/link`. Alice, signed in there, sees the server's name, the subdomain `alice-home`, and the scopes, unticks `files:write`, and approves. The command prints the assigned `alice-home.wanix.localhost`.
  2. The link shows under Linked servers in wanix.io's account settings, and in the self-hosted admin UI with Unlink.
  3. `curl http://alice-home.wanix.localhost:8443/` answers from the self-hosted server through the tunnel, and its log shows the edge's signed header. A request to `localhost:8090` with a forged `X-Forwarded-Host` is refused in tunnel mode.
  4. A refresh with the server's stored refresh token but no `private_key_jwt` assertion is refused; the same refresh with the assertion works.
  5. "Sign in with wanix.io" on the self-hosted server signs Alice in as its admin. Signing out and in again lands on the same local user, keyed by (`iss`, `sub`).
  6. `wanix mount <root> ./mnt` lists and reads Alice's wanix.io files; a write is refused, since `files:write` was unticked.
  7. Unlinking on wanix.io stops the tunnel URL, makes the refresh token and tunnel tokens fail, and leaves `alice-home` in its grace period: another account's `wanix link --name alice-home` is refused.

## Implementation

Each phase works on its own, so subdomains can ship before file access:

1. Link and tunnel: device-flow linking with key registration, `private_key_jwt`, the subdomain registry, and the tunnel edge with a wildcard certificate.
2. Owner file access: file scopes, resource indicators, sender-constrained refresh tokens, and a cloud mount on the server.
3. Sign in with wanix.io: upstream OIDC in hankoid, per-user grants, and the access setting.
4. Later: SNI passthrough or DNS mode, custom domains, DPoP.

## Open issues

- Which parts belong in hankoid and which in Wanix? This draft should probably split into hankoid proposals (key registration, `private_key_jwt` and client credentials, stored clients, upstream sign-in) that a Wanix design depends on.
- Does a Wanix server ever run in the browser? Then the tunnel must work over WebSocket from a page, and the key can't live on disk.
- Should the wanix.io dotfs server offer 9P over WebSocket at launch, or http-dotfs only?
- How many linked servers and subdomains per account, and is either a paid feature?
- Should a subdomain be tied to the server, as proposed, or to the account, so it can move between servers?
- Is edge-terminated TLS acceptable for launch?
- Should a self-hosted server keep a full synced copy of cloud roots (`wanix sync`) or mount them on demand (`wanix mount`) by default?
