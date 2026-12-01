---
slug: builtin-gateway
title: A built-in 9P gateway behind device sign-in
status: implemented
created: 2026-11-09
authors: [progrium]
depends: [device-sign-in]
areas: [gateway, device]
branch: [main]
---

# Proposal: A built-in 9P gateway behind device sign-in

## Abstract

Ship one implementation of the resource contract from [device-sign-in](device-sign-in.md): a 9P-over-WebSocket gateway, as routes in the frontend, that puts device sign-in in front of an existing 9P server that knows nothing about OIDC. It checks the access token at the handshake, rewrites `Tattach` so the user comes from the token rather than the client, passes everything else through, and closes a device's connections the moment it's revoked. It's a reference for other servers and a generic front end for backends that do no authentication.

## Background

Any 9P server can be protected by device sign-in if it meets the resource contract: verify the token, introspect the device at the handshake, and poll the revocations feed. Many backends, such as ZeroFS or a plain `unix!` socket server, do no authentication at all and trust whatever user `Tattach` names.
hyper9's 9P over WebSocket (0021) gives the transport: subprotocol `9p`, one binary message per 9P message. Its dotl translator reconnects with `Trebind` after a dropped connection, and its credential helpers (0119) send a fresh `Authorization` header with every handshake.
Running the gateway in the frontend's process lets revocation reach open sockets directly, without a feed.

## Proposal

Routes under the frontend, one per protected backend:

```yaml
gateway:
  routes:
    - path: /9p/files                       # wss://files.example.com/9p/files
      resource: files
      backend: tcp!zerofs.internal!5564     # or unix!/run/fs.sock, ws://…, wss://…
      versions: [9P2000.L.Z, 9P2000.L, 9P2000.u, 9P2000]
      identity:
        uname: "{username}"
        uid: 1000                           # n_uname for .u and .L; also sent as 9P-Uid
        aname: "/users/{username}"          # optional: forces the attach root
      access: {organization: staff}         # optional, on top of the client's rule
```

Backends use the dial strings h9 already accepts: `tcp!host!port`, `unix!path`, and `ws://` or `wss://`. Plain TCP has no encryption, so it's for a private network only. Each client connection gets its own backend connection, so tags and fids never mix between users.

**It isn't a byte pipe.** A gateway that relays bytes untouched lets the client's `Tattach` claim any user, and a shared backend would believe it. The gateway reads 9P's framing (`size[4] type[1] tag[2]`), handles three messages, and passes everything else through unchanged:

| Message | What the gateway does |
|---|---|
| `Tversion` | Forwards it only if the version is in `versions`, capping `msize`. The reply's version decides how `Tattach` is read |
| `Tauth` | Answers with an error. Authentication already happened at the handshake |
| `Tattach` | Overwrites `uname`, `n_uname` (.u and .L) and `aname` from `identity`, and forces `afid` to `NOFID` |

The dialects are 9P2000, 9P2000.u, 9P2000.L and 9P2000.L.Z. They share framing, and only `Tattach`'s layout differs (.u and .L add `n_uname[4]`). .L.Z's mutation envelope is only on mutating requests, which pass through. A dotl reconnect is a new handshake (the helper runs, the token and device are checked), a new `Tversion` and rewritten `Tattach`, then `Trebind`s. Any other version string is refused.

**`Trebind` escapes an `aname`.** It binds a fid by inode number, not by walking from the attach root, so a client can name any inode the backend serves. On a shared backend with a per-user `aname`, either the backend must keep rebinds under the attach root, or the gateway refuses `Trebind` on those routes.

**Also:**

- the handshake takes `Authorization: Bearer`, and answers 401 with `resource_metadata` without a valid token;
- `POST {path}/ticket` for browsers, which can't send headers with a WebSocket handshake, and `?ticket=` on the handshake; tickets are single use, 30 seconds, and kept in a `hankoid.gateway_tickets` table so they work across replicas;
- a ping after 30 seconds idle, matching 0021's client and keeping proxies and load balancers from closing idle sockets;
- messages capped at the negotiated `msize`;
- a per-user connection cap;
- `9P-User` and `9P-Uid` in the `101`, from `identity`;
- a registry of device ID to open sockets, which the in-process revocation hook closes with code 4401, and a 10-second poll so revocations on other instances close them too.

## Rationale

- **Routes in the frontend, not a standalone `hankoid serve 9p`.** One process with the provider means in-process revocation, and on a platform such as Cloud Run one service. A standalone server can come later if a backend has to be reached from somewhere the frontend isn't.
- **Rewrite `Tattach`, don't trust it.** It's the only way a backend that does no authentication can be shared by several users.
- **A fixed `uid` per route, and `{username}` and `{user_id}` templates.** Enough for the backends in view; a uid per user would need a Hanko custom field or a map in config.
- **A ticket table rather than signed tickets.** Single use needs state, and the table already has a home in the `hankoid` schema.

## Compatibility

Additive: a new top-level `gateway` key, and routes that exist only when it's configured. Each route needs a resource in `oidc.resources` and `oidc.store: postgres`.

## Security

The gateway turns a token into a backend identity, so the risks are a client attaching as someone else, escaping its attach root, and keeping access after revocation.
`Tattach`'s identity always comes from the route and the token, `Tauth` is refused, and `Trebind` is refused where it could escape an `aname`.
The backend must be reachable only by the gateway: anything that reaches it directly can attach as any user.
Revocation closes sockets in process or within the poll interval, and every reconnect runs the handshake checks again.
Tickets are single use and short lived, so their appearance in a URL is harmless; browser origins other than the frontend's are refused unless listed.

## Done criteria

- [x] `Tauth` is refused, `Tattach` carries the route's identity whatever the client claims, other messages pass through, and the connection outlives the server's read and write timeouts: `TestAttachRewrite` in `gateway`.
- [x] Only allowed versions are negotiated, a dialect a client extends is offered, and nothing is accepted after a failed `Tversion`: `TestVersions`, `TestBackendVersionNotAllowed` and `TestPickVersion` in `gateway`.
- [x] `Trebind` is refused on a route with an `aname` unless `allow_rebind` is set: `TestRebind` in `gateway`.
- [x] The handshake needs a valid token and the route's access, and the connection cap is per user and route: `TestHandshakeAuth` in `gateway`.
- [x] Tickets, from a bearer token or a browser session, work once: `TestTickets` in `gateway`.
- [x] Revoking a device closes its connections: `TestRevocationCloses` in `gateway`.
- [x] A WebSocket backend: `TestWebSocketBackend` in `gateway`.
- [x] Route config errors: `TestConfigErrors` in `gateway`.

## Implementation

1. `gateway.routes` config and validation.
2. The WebSocket front end and backend dialing.
3. `Tversion`, `Tauth` and `Tattach` handling for each dialect.
4. The socket registry, close on revoke, and the revocations poll.
5. Tickets, `9P-User` and `9P-Uid`, pings, and limits.

## Updates

### 2026-11-09: as built

Built as the last step of the device-sign-in PR. Decisions and differences:

- `Trebind` is refused with `EPERM` on routes with an `aname`, unless the route sets `allow_rebind: true`. Without it, open files on those routes don't survive an h9 reconnect.
- `Tversion` passes when the client's version, or a dialect it extends, is allowed: a 9P2000.L.Z client on a .L-only route is offered 9P2000.L. A backend answering a version that wasn't offered or isn't allowed gets the client `unknown`.
- Anything before a version is agreed closes the connection (1008), and a message over `msize` closes it (1009).
- `path` defaults to the resource audience's path. Defaults: `max_msize` 1 MiB, `max_conns_per_user` 16, `uname` `{username}`.
- A browser can also get a ticket with its hankoid session cookie and `X-Gateway-UI: 1`, and `origins` lists other origins allowed to connect.
- The tests run against a small in-process fake 9P server rather than a recorded 9P2000.L.Z session.

### 2026-12-01: demo

A walkthrough and a scripted version, in [demo/README.md](../demo/README.md#9p-through-the-gateway). It uses `demo/ninep`, a tiny 9P2000 server whose only file reads back the identity the connection attached with, and a 9P-over-WebSocket client that gets its token from `hankoid cred get`.

- **Walkthrough:** route `/9p/files` to `ninep serve`. A handshake without a token gets 401 with `resource_metadata`. After `hankoid login`, `ninep cat -uname mallory … whoami` prints `uname=alice`, with `9P-User: alice` on the 101, because the gateway rewrote the Tattach. A connection held open with `ninep hold` closes with 4401 when the device is removed at `/account/devices`, and the next handshake is refused.
- **Scripted:** `TestBuiltinGatewayDemo` in `demo`.
