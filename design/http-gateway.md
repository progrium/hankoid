---
slug: http-gateway
title: An HTTP gateway behind device sign-in and browser sessions
status: draft
created: 2026-12-01
authors: [progrium]
depends: [builtin-gateway]
areas: [gateway, device]
branch: []
---

# Proposal: An HTTP gateway behind device sign-in and browser sessions

## Abstract

Add HTTP reverse-proxy routes to the gateway, beside its 9P routes, so an existing HTTP service that knows nothing about OIDC can sit behind hankoid. A request is let through when it carries an access token for the route's resource (from `hankoid login` and `hankoid cred get`) or, on routes that allow it, the browser's hankoid session. The gateway checks the route's access rule, strips the client's credentials and any identity headers it sent, adds headers naming the signed-in user, and proxies to the backend. Removing a device ends its in-flight requests and upgraded connections, reusing the 9P gateway's device registry and revocations poll.

## Background

The [builtin-gateway](builtin-gateway.md) proposal put device sign-in in front of 9P servers: routes under `gateway.routes` on the frontend, where 9P over WebSocket comes in with a bearer token and goes out to a 9P backend as the user the token names ([spec/gateway.md](../spec/gateway.md)).
hankoid has no equivalent for plain HTTP. The frontend's only reverse proxies are to Hanko itself: the admin API under `/admin/api/` and the public API as the catch-all ([frontend/frontend.go](../frontend/frontend.go)). A web app, an internal API, or a dashboard that does no authentication of its own can't be put behind device sign-in or hankoid's browser sign-in without a separate proxy such as oauth2-proxy, which would need its own OIDC client, its own cookie, and no knowledge of device revocation.
The pieces it needs already exist: `Provider.Authenticate` checks an access token's signature, audience, client and device on every call ([spec/oidc.md](../spec/oidc.md#protected-resources)); the frontend can validate a browser's Hanko session; route access rules are `frontend.AccessRule`; resource metadata at `/.well-known/oauth-protected-resource{path}` lets `hankoid login URL` find everything; and the gateway keeps a registry of open connections by device that the in-process revocation hook and a 10-second poll close.

## Proposal

### Configuration

A new list, `gateway.http_routes`, beside the 9P `gateway.routes`:

```yaml
oidc:
  resources:
    - id: grafana
      audience: https://auth.example.com/apps/grafana
gateway:
  http_routes:
    - resource: grafana                       # path defaults to the audience's: /apps/grafana
      backend: http://grafana.internal:3000   # http:// or https://, or unix!/run/app.sock
      strip_prefix: false                     # forward /apps/grafana/x as /x when true
      browser: true                           # also accept the hankoid browser session
      access: {organization: staff}           # required when browser is true
      identity:
        headers:                              # the default set
          X-Forwarded-User: "{username}"
          X-Forwarded-User-Id: "{user_id}"
      # preserve_host: false, max_body: 0 (unlimited), timeout: 60s, max_conns_per_user: 64
```

Validation follows the 9P routes: the resource must be in `oidc.resources`, `path` must match the audience's path, and the audience's host should be the frontend's. A path may not be `/`, overlap another route (9P or HTTP), or fall under the frontend's own prefixes (`/signin`, `/admin`, `/account`, `/device`, `/oidc`, `/assets`, `/.well-known`); each is a startup error. Templates take `{username}` and `{user_id}`, as in the 9P gateway, and also `{device_id}`, which is empty for browser requests. Header names must be valid tokens, and can't be hop-by-hop headers, `Host`, `Cookie`, `Authorization` or `Content-Length`.

### Routing

A route serves `{path}` and everything under `{path}/`, for every method, registered on the frontend's mux ahead of the Hanko public-API catch-all. The backend gets the path unchanged unless `strip_prefix` is set, plus `X-Forwarded-Prefix: {path}`, and `X-Forwarded-For`, `-Host` and `-Proto` as the frontend's [trusted-proxy rules](../spec/config.md#client-ip-and-reverse-proxies) compute them. `Host` is the backend's unless `preserve_host` is set.
Responses pass through unchanged except: `Set-Cookie` for the Hanko session cookie's name is dropped, and a `Location` naming the backend's own origin is rewritten to the frontend's. Bodies are never rewritten.

### Authentication

Each request is authenticated on its own:

1. **Bearer token.** `Authorization: Bearer <access token>` is checked with `Provider.Authenticate` for the route's audience, which also checks that the device is still active. A non-Bearer `Authorization` is refused with 401 `invalid_request`.
2. **Browser session.** Without an `Authorization` header, on a route with `browser: true`, the Hanko session cookie is validated as `/signin` and `/admin` already do. The request then has no device.
3. **Neither.** A browser navigation (`GET` or `HEAD` with `Sec-Fetch-Mode: navigate`, or `Accept` preferring `text/html`) on a browser route is redirected to `/signin?next={original URL}`, and `/signin` labels it with the route's path. Anything else gets 401 with `WWW-Authenticate: Bearer resource_metadata="…"` and a JSON body naming `hankoid login {audience}`, exactly like the 9P handshake.

Then the route's `access` rule is checked against the user (403 if it refuses), and the per-user, per-route cap on concurrent requests and upgraded connections (429 over it).
For session-authenticated requests with an unsafe method (anything but `GET`, `HEAD` and `OPTIONS`), `Sec-Fetch-Site: cross-site` is refused with 403, and a request with neither `Sec-Fetch-Site` nor a same-origin `Origin` is refused too, so a cookie can't be used for cross-site form posts against the backend. Bearer requests are not subject to this.

### Identity passing

Before forwarding, the gateway removes from the request: `Authorization`, the Hanko session cookie (other cookies stay, so the backend's own cookies work), every header named in the route's `identity.headers`, and every header starting with `X-Hankoid-`. It then sets each `identity.headers` entry from its template, plus `X-Hankoid-Auth: bearer` or `session` and, for bearer requests, `X-Hankoid-Device: {device_id}` and `X-Hankoid-Client: {client_id}`. A client can't send any of these and have them reach the backend.
A template that expands with an unusable value (an empty username, say) refuses the request with 403, like the 9P gateway's `expand`.

### Revocation and long-lived requests

Because every request is authenticated, a removed device's next request fails at once. In-flight requests and upgraded connections (WebSocket and other `101`s, server-sent events, long polls) are registered by device in the gateway's existing registry, keyed the same way as 9P connections. Removing a device cancels their contexts and closes their connections immediately on the instance that removed it and within 10 seconds on other instances, through the revocations poll the gateway already runs. An upgraded connection is closed at the TCP level, since the gateway doesn't speak whatever protocol it carries.
Session-authenticated upgraded connections have no device: the gateway re-validates their session every 60 seconds and closes them when it's gone, or when the user no longer passes `access`.

### Backends

- `http://…` and `https://…`, with the system's root CAs.
- `unix!path`, HTTP over a unix socket on the same machine, using the dial string the 9P gateway already accepts.

As with 9P, the backend must accept connections only from the gateway: anything that reaches it directly can send identity headers of its own.

## Rationale

- **A separate `http_routes` list, not a scheme switch on `gateway.routes`.** A 9P route's `ws://` backend is 9P over WebSocket, so `http://` beside it would be ambiguous, and most of a 9P route's keys (`versions`, `uid`, `aname`, `allow_rebind`, `max_msize`) mean nothing for HTTP. Two lists keep validation and the spec readable while sharing the provider, registry and poll.
- **In the frontend, not a standalone proxy.** Same reasons as the 9P gateway: in-process revocation, one service on platforms such as Cloud Run, and no second OIDC client or cookie. A standalone `hankoid serve gateway` can come later for backends the frontend can't reach.
- **Authenticate every request, don't mint a gateway cookie.** `Authenticate` already checks the device per call, so revocation needs nothing new for ordinary requests, and the browser path reuses the session the user already has. The cost is a database lookup per bearer request and a Hanko call per session request; see Open issues.
- **Path routes on the frontend's host, not host-based routes.** The Hanko cookie is scoped to the frontend's host, and resource metadata and `hankoid login` already assume the audience's host is the frontend's. Host-based routes on other domains would need the gateway to be an OIDC relying party with its own cookie per host; that's the main candidate for a follow-up proposal.
- **Headers, not a signed assertion, for identity.** Plain headers are what off-the-shelf apps (Grafana's auth proxy, Gitea's reverse-proxy auth, many others) already read, and the 9P gateway also trusts the network boundary. A short-lived signed JWT for backends that want to verify the gateway is left as an open issue.
- **`browser` off by default, and `access` required with it.** A bearer token was issued to a client whose `access` rule and `resources` already gate it. A browser session belongs to any Hanko user, so a route that accepts one must say who may use it.
- **Rejected: forwarding the access token to the backend.** It works only for bearer requests, and a backend that verifies tokens itself can already use the resource contract directly instead of the gateway.

## Compatibility

Additive: a new `gateway.http_routes` key and routes that exist only when it's configured. Each route needs a resource in `oidc.resources` and `oidc.store: postgres`, as 9P routes do. Configured paths are taken out of the Hanko public-API catch-all; a path that collides with a frontend route is a startup error, so no existing route changes.
`/signin` learns to label gateway paths, and `/.well-known/oauth-protected-resource{path}` is served for HTTP routes' audiences as it is for 9P routes'. `hankoid login` and `hankoid cred get` work unchanged, since `cred get` already prints a ready `Authorization` header. The spec gains an HTTP section in `spec/gateway.md` and the new keys in `spec/config.md` when this is implemented.

## Security

What's new is that a token or a browser session can now reach arbitrary HTTP backends as a named user. The risks are a client claiming someone else's identity, a backend seeing credentials it shouldn't, cross-site requests riding the session cookie, and access surviving revocation.

- **Forged identity.** Every identity header, and every `X-Hankoid-` header, is removed from the request before the gateway sets its own, and the backend must be reachable only by the gateway.
- **Credential leakage.** `Authorization` and the Hanko session cookie are removed before forwarding, so a backend never sees a token or session it could replay against hankoid or another resource. A backend can't set the session cookie either.
- **Same-origin backends.** A backend's pages are served on the frontend's origin, so script on them can call the frontend's own same-origin APIs (`/account`, `/device`, the Hanko public API) with the user's cookie. Only route backends trusted as much as hankoid itself; the spec will say so, and host-based routes on separate origins are the fix for untrusted ones.
- **CSRF.** Session-authenticated unsafe methods need a same-site `Sec-Fetch-Site` or a same-origin `Origin`; bearer requests can't be forged cross-site.
- **Revocation.** Bearer requests are checked against the device on every request; in-flight and upgraded ones are cancelled by the registry and poll; session-authenticated upgrades are re-validated every 60 seconds.
- **Open redirects.** `/signin?next=` gets the original request's path and query on the frontend's own origin, through the existing `safeNext`.

## Done criteria

- [ ] Route config errors, including paths that collide with frontend routes or 9P routes, and `browser: true` without `access`: `TestHTTPConfigErrors` in `gateway`.
- [ ] A bearer token for the route's audience is let through; a missing, malformed, wrong-audience or revoked-device token gets 401 with `resource_metadata`; `access` refuses with 403; the per-user cap gives 429: `TestHTTPBearerAuth` in `gateway`.
- [ ] On a browser route, a valid session is let through, a navigation without one is redirected to `/signin?next=…`, and a non-navigation gets 401; on a non-browser route the session is ignored: `TestHTTPSessionAuth` in `gateway`.
- [ ] Identity headers the client sends never reach the backend, the route's headers do, and `Authorization` and the session cookie are stripped while other cookies pass: `TestHTTPIdentityHeaders` in `gateway`.
- [ ] Session-authenticated cross-site unsafe requests are refused, and bearer ones aren't: `TestHTTPCSRF` in `gateway`.
- [ ] `strip_prefix`, `X-Forwarded-*`, `Location` rewriting and dropping a backend's `Set-Cookie` for the session cookie: `TestHTTPProxying` in `gateway`.
- [ ] Removing a device cancels its in-flight streaming request and closes its upgraded WebSocket, in process and via the poll: `TestHTTPRevocationCloses` in `gateway`.
- [ ] A unix-socket backend: `TestHTTPUnixBackend` in `gateway`.
- [ ] Demo: an HTTP service behind the gateway, in `demo/README.md`.
  - Add `demo/whoami`, a tiny HTTP server on 127.0.0.1:5650 that answers `/` with the identity headers it received and whether any `Authorization` or `hanko` cookie reached it, and `/stream`, which writes a line every second until the client goes away. Route it in `demo/hankoid.yaml` as resource `web` at `http://localhost:8080/apps/whoami`, with `browser: true` and alice's access.
  - **Walkthrough:** `curl -si http://localhost:8080/apps/whoami/` shows 401 with `resource_metadata`. `hankoid login --name demo-http http://localhost:8080/apps/whoami` and approve. `curl -s -H "$(hankoid cred get http://localhost:8080/apps/whoami)" -H 'X-Forwarded-User: mallory' http://localhost:8080/apps/whoami/` prints `user=alice auth=bearer device=…` and `authorization=absent`. Opening http://localhost:8080/apps/whoami/ in the signed-in browser shows `user=alice auth=session cookie=absent`, and in a private window lands on `/signin`. `curl -N -H "$(hankoid cred get …)" …/apps/whoami/stream` keeps printing until demo-http is removed at `/account/devices`, then stops, and the next `curl` gets 401.
- [ ] Scripted: `TestHTTPGatewayDemo` in `demo` runs the walkthrough headless: the 401, a device login, the bearer request with a forged header, the session request with alice's admin-API session, the redirect without one, and the stream ending within 15 seconds of the device's removal.

## Implementation

1. `gateway.http_routes` config and validation, including collisions with frontend and 9P paths.
2. The reverse proxy: routing, `strip_prefix`, forwarded headers, `Location` and `Set-Cookie` handling, unix backends.
3. Authentication: bearer, browser session, the redirect and 401 answers, `access`, the cap and the CSRF rule.
4. Identity headers and stripping.
5. Registering in-flight and upgraded requests in the device registry, cancelling them on revoke, and re-validating session upgrades.
6. `/signin` labels and resource metadata for HTTP routes.
7. `demo/whoami`, the demo config and walkthrough, and `TestHTTPGatewayDemo`.
8. The spec: an HTTP section in `spec/gateway.md` and the keys in `spec/config.md`.

## Open issues

- Per-request cost: every bearer request does a device lookup and every session request a Hanko `/sessions/validate` call. A short cache (a few seconds, cleared by the revocation hook) would cut both, at the price of that much delay for session sign-outs on other instances. Measure before adding one.
- Should routes optionally add a short-lived JWT signed by the provider (`X-Hankoid-Assertion`, audience the resource) so a backend can verify requests came through the gateway, instead of relying only on the network boundary?
- Is `X-Forwarded-User` the right default header name, or should the default be `X-Hankoid-User` and leave app-specific names to config?
- Host-based routes on separate origins, for backends that shouldn't share the frontend's origin, as a follow-up proposal.
