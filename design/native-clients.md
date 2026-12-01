---
slug: native-clients
title: Public native clients with the code flow and PKCE
status: draft
created: 2026-12-01
authors: [progrium]
depends: []
areas: [oidc]
branch: []
---

# Proposal: Public native clients with the code flow and PKCE

## Abstract

Let a native app sign in to hankoid with the authorization code flow and PKCE, as a public client, following RFC 8252. Today a client with `token_endpoint_auth_method: none` may only use the device grant, and redirect URIs must be `https` or loopback `http`, so an iPhone app that opens the sign-in page in the system browser and gets the code back through its own URL scheme can't be configured. This proposal allows public `authorization_code` clients when they require PKCE, and lets them register private-use URI scheme redirects such as `xyz.progrium.hankoid.approver:/oidc/callback`. They get the same ID and access tokens as web clients, and no refresh tokens unless configured for them, in which case the sign-in becomes a device with device-sign-in's refresh tokens. The first user is the [approver-app](approver-app.md).

## Background

The provider's clients are described in [spec/oidc.md](../spec/oidc.md) and [spec/config.md](../spec/config.md). A web client has a secret and a `https` or loopback redirect URI, and gets no refresh token. A device client is public (`token_endpoint_auth_method: none`), uses only the device grant, and gets refresh tokens.
The config check refuses `none` with `authorization_code` ("token_endpoint_auth_method none is only allowed with grant_types [device_code]"), and `validateRedirect` refuses any scheme other than `https`, or `http` on loopback.
A native app can't keep a client secret: anything in the app bundle can be extracted. RFC 8252 says native apps should be public clients, use PKCE, and receive the code through a claimed `https` URL, a loopback listener, or a private-use URI scheme named after a domain the developer controls (§7.1). On iOS, `ASWebAuthenticationSession` opens the sign-in page in a browser sheet that shares Safari's cookies, so passkeys and an existing Hanko session work, and hands the redirect to the app that started it, never to another app that claims the same scheme.
The device grant is the alternative, and it needs a second screen or a copied code, which is the wrong ceremony for an app that is already on the phone with a browser.

## Proposal

### Configuration

A client is a **public native client** when it has `token_endpoint_auth_method: none` and `grant_types: [authorization_code]`.

```yaml
oidc:
  clients:
    - id: hankoid-approver
      name: hankoid Approver
      token_endpoint_auth_method: none
      grant_types: [authorization_code]
      require_pkce: true
      redirect_uris: [xyz.progrium.hankoid.approver:/oidc/callback]
      scopes: [openid, profile]
      access: {any_user: true}
```

- Startup checks: a public native client must set `require_pkce: true`, must not have a secret, and can't also list `device_code`. It may list `refresh_token` in `grant_types`, and then `offline_access` in `scopes` and `resources`, as a device client does (below); without `refresh_token` it can't list `offline_access`.
- Its `redirect_uris` may use a private-use scheme as RFC 8252 §7.1 defines: a scheme containing at least one `.`, in reverse domain order, followed by `:/` and a path, with no authority, query, or fragment. Each is still an exact-match entry. `https` and loopback `http` redirect URIs stay allowed too.
- Private-use schemes are refused for confidential clients and in `post_logout_redirect_uris`, which keep today's rules.
- Device clients and web clients don't change.

### Endpoints

- **Authorize** treats a public native client like a web client, with PKCE required: a request without `code_challenge`, or with a method other than `S256`, redirects with `error=invalid_request`. An exact-match private-use redirect is followed like any other.
- **Token** accepts `grant_type=authorization_code` from a public native client with `client_id` in the body and no client authentication, and requires `code_verifier`. A secret sent by a public client, by any method, is `invalid_client`. Everything else, code lifetime, single use, the Hanko session tie, and the client's `access` rule, is as for web clients.
- **Tokens** are a web client's: an ID token and an access token for `{issuer}/userinfo`, no refresh token.
- **Refresh tokens**, for a native client with `grant_types: [authorization_code, refresh_token]` that asked for `offline_access`: redeeming the code also creates a device, as approving at `/device` does in [device-sign-in](device-sign-in.md), named for the client, and returns a refresh token for it. From then on the tokens are a device client's: they carry `did`, may name one of the client's `resources` with RFC 8707's `resource`, rotate with device-sign-in's rules and TTLs, and stop working when the device is removed at `/account/devices`. The first user is the [approver-app](approver-app.md), whose reads [account-management](account-management.md) authenticates with them.
- **Discovery** lists `none` in `token_endpoint_auth_methods_supported` whenever a public client of either kind is configured, not only with the Postgres store. Nothing else changes.
- The memory store is enough for public native clients, as for web clients, unless they're configured for refresh tokens, which need `store: postgres` like device clients.

## Rationale

- **Private-use schemes, not only claimed `https` URLs.** A claimed URL needs an `apple-app-site-association` file on a domain the app is associated with, and one app build can't be associated with every self-hosted hankoid's domain. A private-use scheme works with any issuer, and PKCE makes an intercepted code useless.
- **PKCE required, not optional.** Without a secret, PKCE is the only thing that binds the code to the app that asked for it. RFC 9700 requires it for public clients.
- **Refresh tokens only when configured, as devices.** A native client gets no refresh token unless it's configured for one. When it is, its sign-in becomes a device, so it shows up and can be removed in the same place as every other long-lived sign-in, and reuses device-sign-in's rotation and revocation instead of a second set of rules. The approver app needs one for its reads, because its trusted-device key needs Face ID for every signature.
- **Not a new grant type or client kind keyword.** `none` plus `authorization_code` already says what the client is; a separate `native: true` flag would only restate it.

## Compatibility

Config that's refused today becomes valid: `token_endpoint_auth_method: none` with `grant_types: [authorization_code]` and `require_pkce: true`, and private-use scheme redirect URIs on such clients. Every config that's valid today means the same. A native client may also be configured for refresh tokens, which creates a device on code redemption.
The token endpoint accepts unauthenticated code redemption from public native clients only. Discovery may list `none` with the memory store.
No change to routes, the schema, the resource contract, the gateway, or Hanko; refresh tokens for native clients reuse device-sign-in's tables.

## Security

What's new: an app that knows a public native client's ID can run the code flow for it and receive the code at a private-use redirect.

- **Code interception** by another app claiming the same scheme is defeated by PKCE: the code is useless without the verifier, which never leaves the app that started the flow. `ASWebAuthenticationSession` also returns the redirect only to its caller.
- **Client impersonation:** a public client's ID isn't a secret, so anyone can sign in "as" it, exactly as with device clients. That's why it gets no refresh token unless configured for one (and then only as a device the user can see and remove), its `access` rule still applies, and the first one's tokens grant nothing beyond userinfo.
- **Redirect abuse:** redirects are exact matches, private-use schemes need a reverse-domain shape and only apply to public clients, and error pages for unknown clients and redirects still never redirect.
- **Downgrade:** `require_pkce` is mandatory for these clients, and the existing check refuses a verifier for a code issued without a challenge.

## Done criteria

- [ ] Demo: sign in from the iPhone approver app, as step 1 of the [approver-app](approver-app.md) demo, with `demo/hankoid.yaml` gaining the `hankoid-approver` client above (access `{users: [bob@example.com]}`).
- [ ] Scripted: `TestNativeClientDemo` in `demo` runs the code flow for `hankoid-approver` with a session from the admin API, reads the `xyz.progrium.hankoid.approver:/oidc/callback?code=…` redirect without following it, redeems the code with the verifier and no secret, and checks the ID token; a redemption without the verifier, or with a wrong one, is refused.
- [ ] Config: a public native client without `require_pkce`, with a secret, with `device_code` or `offline_access`, a private-use redirect on a confidential client or in `post_logout_redirect_uris`, and malformed private-use URIs (no dot, an authority, a query, a fragment) are each refused: `TestNativeClientConfig` in `oidc`.
- [ ] Endpoints: authorize without PKCE or with `plain` fails, the token endpoint accepts a public native client's code with the verifier only, refuses any client secret it's sent, issues no refresh token, and discovery lists `none` with the memory store: `TestNativeClientCodeFlow` in `oidc`.
- [ ] Refresh tokens for a native client configured with `refresh_token`: code redemption with `offline_access` creates a device and a refresh token, refreshes rotate and take a `resource` from the client's `resources`, removing the device at `/account/devices` stops them, a client without `refresh_token` gets none, and the memory store refuses such a client at startup: `TestNativeClientRefresh` in `oidc`.

## Implementation

1. Config: allow `none` with `authorization_code` under the checks above, and private-use redirect URIs for those clients.
2. Authorize and token endpoint changes, and discovery.
3. The `hankoid-approver` client in `demo/hankoid.yaml` and `TestNativeClientDemo`.
4. The spec: [spec/oidc.md](../spec/oidc.md) and [spec/config.md](../spec/config.md).
