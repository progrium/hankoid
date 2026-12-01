---
slug: key-bound-machine-tokens
title: Key-bound machine tokens
status: draft
created: 2026-12-01
authors: [progrium]
depends: [machine-enrollment, machine-revocation]
areas: [oidc, machine, cli]
branch: []
---

# Proposal: Key-bound machine tokens

## Abstract

Let an enrolled machine ask for an access token whose `cnf.jkt` claim names a second key it holds, such as the key it uses for TLS, proven in the same `client_credentials` request. The request adds two optional parameters, `cnf_jwk` and `cnf_proof`; the proof is a JWT signed by the key to bind and tied to that request's client assertion by its `jti`. The token is otherwise the machine token from [machine-enrollment](machine-enrollment.md), stays a 5-minute bearer token at hankoid's own resources, and gives sender-constraint only to resources that choose to compare `cnf.jkt` with the key their peer proved, for example a TLS peer key. There's no token exchange, DPoP, or mTLS client authentication. Off by default behind `oidc.machines.bound_tokens`.

## Background

hankoid's tokens carry no `cnf` claim (see [spec/oidc.md](../spec/oidc.md)), so nothing in a token ties it to a key. [machine-enrollment](machine-enrollment.md) gives a machine its own `machine:<uuid>` identity and a key that signs every token request, but the tokens it gets are plain bearer tokens: `private_key_jwt` proves possession at issue, not at use. It lists DPoP, mTLS-bound tokens, and token exchange as non-goals, and [machine-revocation](machine-revocation.md) teaches resources to accept and introspect those tokens as bearer tokens.
Some resources already authenticate their peer with a key, most often over TLS with a self-generated connection key and a self-signed certificate. What they lack is a statement from the issuer that this key belongs to this principal. Today such a resource has to get that statement from somewhere else, for instance a service that signs short-lived key bindings of its own, which is a second issuer for the same identities. A token from hankoid that names the key would replace it.
RFC 8693 token exchange is the usual way to mint a key-bound token from an unbound one. A machine doesn't need it: every machine token request is already authenticated with the machine's key, so the request can carry the second key and its proof directly, and the token is born bound.

Goals:

- A machine gets a token bound to a key it holds, in one request, with no new grant type and no new endpoint.
- The bound key is separate from the machine key, so it can rotate without re-enrolling and the machine key can stay in its credential broker or hardware.
- A resource can verify the binding locally, from the token and the key its peer proved, with no call to hankoid.
- Nothing changes for unbound tokens, for user and device tokens, or for resources that ignore `cnf`.

Non-goals: binding user or device tokens, token exchange, DPoP proofs at use, mTLS client authentication at the token endpoint (RFC 8705), certificate-bound tokens (`cnf.x5t#S256`), and making hankoid's own resources (the gateway, userinfo) enforce the binding.

## Proposal

### Configuration

```yaml
oidc:
  machines:
    enabled: true
    bound_tokens: true   # new, default false: cnf_jwk and cnf_proof are refused
```

With `bound_tokens` on, discovery adds `"hankoid_bound_tokens_supported": true`. It's a startup error to set it while `machines.enabled` is false.

### Request

The machine token request from [machine-enrollment](machine-enrollment.md), plus `cnf_jwk` and `cnf_proof`:

```http
POST /oidc/token
Content-Type: application/x-www-form-urlencoded

grant_type=client_credentials
&client_id=machine%3A<uuid>
&client_assertion_type=urn%3Aietf%3Aparams%3Aoauth%3Aclient-assertion-type%3Ajwt-bearer
&client_assertion=<assertion JWT, signed by the machine key>
&resource=https%3A%2F%2Fnodes.example.com%2Fconnect
&scope=connect
&cnf_jwk=<public JWK of the key to bind, as JSON>
&cnf_proof=<proof JWT, signed by that key>
```

- `cnf_jwk` is a public JWK of the same kinds as a machine key: `{"kty":"OKP","crv":"Ed25519","x":…}` (`EdDSA`) or `{"kty":"EC","crv":"P-256","x":…,"y":…}` (`ES256`), with the same refusals: private members, other curves, `x5c`, `jku`, and other remote key references.
- The key must not be the machine's enrolled key: hankoid compares RFC 7638 thumbprints and refuses a match.
- Both parameters are present or neither is, and each appears at most once.

### Proof

`cnf_proof` is a compact JWS signed by the key in `cnf_jwk`:

```json
{"typ": "hankoid-cnf+jwt", "alg": "EdDSA"}
```

```json
{
  "iss": "machine:<uuid>",
  "aud": "https://auth.example.com/oidc/token",
  "assertion_jti": "<the jti of client_assertion in this request>",
  "iat": 1796032800,
  "exp": 1796032860
}
```

- `alg` is fixed by the key type, as for machine keys. `typ` must be exactly `hankoid-cnf+jwt`, so a client assertion or an enrollment proof can't stand in for it, and a proof can't stand in for them.
- `iss` must equal `client_id`, and `aud` the exact public token URL, as for the assertion.
- `assertion_jti` must equal the `jti` of the `client_assertion` sent with it. The assertion's `jti` is already recorded once in `oidc_jwt_replays`, so the proof is good for exactly one request and needs no replay record of its own.
- Time checks are the assertion's: a lifetime of at most `assertion_max_age`, `exp` after `iat`, and `clock_skew` at both ends.

### Processing

After the existing checks have authenticated the machine and validated the resource and scope, in order:

1. If either parameter is present and `bound_tokens` is off, refuse.
2. Parse `cnf_jwk`, compute its thumbprint, and refuse it if it equals the machine key's.
3. Verify `cnf_proof` against `cnf_jwk` and check its claims as above.
4. Issue the token with `cnf.jkt` set to the thumbprint from step 2.

The proof is checked only after the assertion, so an unauthenticated caller learns nothing from it. Issuing a bound token logs the machine, the resource, and the bound thumbprint; the proof is never logged.

### Token

The machine token, with one more claim:

```json
{
  "iss": "https://auth.example.com/oidc",
  "sub": "machine:<uuid>",
  "client_id": "machine:<uuid>",
  "principal_type": "machine",
  "aud": "https://nodes.example.com/connect",
  "scope": "connect",
  "cnf": {"jkt": "<RFC 7638 SHA-256 thumbprint of cnf_jwk, base64url, no padding>"},
  "iat": 1796032800,
  "exp": 1796033100,
  "jti": "<random>"
}
```

- `cnf.jkt` is the confirmation member defined by RFC 9449 and carried in the RFC 7800 `cnf` claim. The response's `token_type` stays `Bearer`: hankoid doesn't ask for DPoP proofs at use, and a resource that ignores `cnf` treats the token exactly as an unbound one.
- **Lifetime.** `access_token_ttl` (5 minutes by default), and never longer. A bound token stands in for a key binding, so revoking the machine reaches a resource that only verifies locally within one lifetime. Clients fetch a new one before each expires.
- **Introspection** of a bound token adds `cnf` to the answer from [machine-revocation](machine-revocation.md), as RFC 7662 allows. `Principal` gains `KeyThumbprint`, empty for unbound tokens, so an in-process resource can check it too. hankoid's own resources don't.

### Resource contract

Documented in the spec next to the machine contract from [machine-revocation](machine-revocation.md), for resources that want the binding:

- Verify the token as for any machine token: signature, `iss`, `typ`, `aud`, `exp`, `principal_type`, and scopes.
- Get the peer's public key from a channel where the peer proved possession of it, such as the TLS handshake's `CertificateVerify`, never from a key the peer merely names. Compute its RFC 7638 thumbprint and require it to equal `cnf.jkt`.
- A token without `cnf` is unbound. A resource that requires binding refuses it; one that doesn't treats it as a bearer token.
- Within one connection, a replacement token must carry the same `cnf.jkt`, or the resource closes the connection.

### Errors

RFC 6749 token errors, with an `error_description` that names the parameter:

| Condition | Error |
|---|---|
| `bound_tokens` off, only one of the two parameters, a repeated parameter, a malformed or refused JWK, or the machine's own key | `invalid_request` |
| A malformed proof, a bad signature, a wrong `typ`, `iss`, or `aud`, an `assertion_jti` mismatch, or a proof outside its time window | `invalid_request` |

The machine's own failures (a bad or replayed assertion, an unknown resource, a scope outside its permissions) keep their existing errors and are reported first.

### Client library and command

- `machine.Client.Token` takes an optional key to bind: `Token(ctx, cr, resource, scopes, machine.BindKey(signer))`, where `signer` is an `ed25519.PrivateKey`, an `*ecdsa.PrivateKey` on P-256, or another `crypto.Signer` for one of them. The library builds `cnf_jwk` and `cnf_proof` from the assertion it's about to send. The extra argument is variadic, so existing callers don't change.
- `hankoid machine token <alias> --resource R --scope S --bind-key FILE [--header]` reads a PKCS#8 PEM private key from `FILE` and caches tokens per alias, resource, scope set, and bound thumbprint.

### Demo resource

`examples/whoami` from [machine-enrollment](machine-enrollment.md) gains `--tls-cert`, `--tls-key`, and `--require-cnf`. With `--require-cnf` it serves HTTPS, requires a client certificate (any, self-signed included, since the token is what vouches for the key), and accepts a token only if its `cnf.jkt` equals the thumbprint of the client certificate's public key. The answer adds `cnf_jkt` and `"bound": true`; a missing or mismatched binding is 401 with a reason. The compose setup gets a `whoami-tls` service on port 8443 with resource `whoami-tls` (`allow_machines: true`), and the demo config turns on `bound_tokens` and adds `whoami-tls: [read]` to the `node` profile.

### Example consumer

This section is illustrative, not part of the change.
Take a fleet of nodes that connect to each other over TLS, each with a connection key it generated and a self-signed certificate. Today a registry signs short-lived statements that bind each node's connection key to its identity, and a node presents one when it connects. With this proposal, each node enrolls as a machine with a profile that allows `connect` on the fleet's connect resource, asks hankoid for a token for that audience bound to its connection key, and sends the token in its first message on the connection. The accepting node verifies the token locally against hankoid's JWKS, checks `aud`, `principal_type: machine`, and that `cnf.jkt` equals the thumbprint of the peer's TLS key, and from then on knows its peer as `machine:<uuid>`. The registry stops signing bindings; it can keep its own resource and scopes for registration.

## Rationale

- **Parameters on the existing request, not RFC 8693 token exchange.** Exchange takes a subject token and returns a new one, which is the right shape for binding a token someone else holds, such as a user's. A machine authenticates with its key at every token request, so the binding can be proven in that request and the token is bound from birth. Exchange would add a grant type, a second round trip, and a window in which an unbound token exists, for no gain. Binding user or device tokens would need exchange or DPoP and is out of scope.
- **A separate key, never the enrolled one.** An earlier sketch also allowed binding to the machine key itself, for a node that uses that key for TLS. It's refused instead: a key used for both hankoid authentication and TLS has to be reasoned about across both protocols' signatures, it can't live in a credential broker or hardware that only signs for hankoid, and rotating the TLS key would mean re-enrolling. A machine that wants one key can still bind any key it holds; it just can't be the enrolled one.
- **Proof tied to the assertion's `jti`, not its own replay record.** The assertion is already single-use across replicas, and binding the proof to it makes the pair single-use with no new table and no second `jti` to track. A proof can't be moved to another request, because a fresh assertion has a fresh `jti`.
- **A fixed `typ`.** The proof, the client assertion, and the enrollment proof are all short JWTs with `iss`, `aud`, and `jti`. A distinct `typ` for each stops one being accepted as another, which matters most here because the proof may be signed by a key that also signs TLS handshakes.
- **`cnf.jkt`, not `cnf.x5t#S256`.** The keys this is for are usually raw keys in self-signed certificates, and the thumbprint of the public key is what the resource can compute from any TLS peer, certificate or not. It's also the member a resource would check for DPoP later, so adding DPoP wouldn't change the token.
- **Bearer at hankoid, binding at the resource.** Making the gateway or introspection enforce the binding would need a channel binding design for each protocol. [resource-grants](https://github.com/progrium/hankoid/pull/11) defers DPoP and 9P channel binding until it can be done for every machine token at once; this proposal doesn't do that either. It adds a claim any machine token can carry, and leaves enforcement to resources that can see the peer's key.
- **A global switch, not a per-resource one.** A resource that ignores `cnf` loses nothing from a bound token, so there's nothing to opt into per resource for issuing. Whether a resource should be able to require binding is an open issue.
- **Short lifetime as the revocation bound.** A bound token stands in for a key binding. Keeping it at `access_token_ttl` means revocation reaches resources that never introspect within 5 minutes, as for every other machine token, and rotating the bound key takes effect at the next token.

## Compatibility

Additive and off by default. New config: `oidc.machines.bound_tokens`. The token endpoint accepts `cnf_jwk` and `cnf_proof` on `client_credentials` requests from `machine:` clients when it's on; without them, requests and tokens don't change. Discovery gains `hankoid_bound_tokens_supported` when it's on.
Machine tokens may carry `cnf`, and introspection reports it for them. User and device tokens never carry it. `Principal` gains `KeyThumbprint`.
No migration and no new routes. `machine.Client.Token` gains a variadic option, `hankoid machine token` gains `--bind-key`, and `examples/whoami` gains TLS flags and a compose service.
If [resource-grants](https://github.com/progrium/hankoid/pull/11) lands, its `authorization_details` and these parameters are independent: a request may carry both, and the token carries both `authorization_details` and `cnf`.

## Security

What's new: an enrolled machine can get tokens that name a second key it proved it holds, and a resource can rely on that name to authenticate its peer as the machine.

- **Binding a key the machine doesn't hold** needs a valid proof signed by that key over this request's assertion `jti`, so it fails.
- **Replaying a proof** with another assertion fails the `assertion_jti` check; replaying the whole request fails the assertion's replay record.
- **Substituting one JWT for another** fails on `typ`: a client assertion or enrollment proof isn't a `hankoid-cnf+jwt`, and a cnf proof is refused as an assertion.
- **A stolen machine key** lets the thief bind any key of theirs, the same exposure as today: revoke the machine. A stolen bound token is useless at a resource that checks the binding unless the bound key is stolen too, and is a 5-minute bearer token at one that doesn't.
- **A resource that checks `cnf.jkt` against an unproven key** gets no protection. The resource contract requires the key from a handshake in which the peer signed, and the demo resource uses the TLS client certificate's verified key.
- **Revocation** works as for every machine token: no new tokens from the moment the revocation commits, inactive at introspection, and at most one lifetime at resources that only verify locally.
- **Logs** carry the machine and the bound thumbprint, never a proof or token.

## Done criteria

- [ ] Demo: with `docker compose up` and the demo config, enroll with `hankoid machine enroll --issuer http://localhost:8080/oidc --profile node --name demo --permission whoami-tls:read` and approve it at `/device`. Make a connection key and certificate with `openssl genpkey -algorithm ed25519 -out conn.pem` and `openssl req -new -x509 -key conn.pem -subj /CN=demo -days 1 -out conn.crt`. Then `curl -k --cert conn.crt --key conn.pem -H "$(hankoid machine token demo --resource https://localhost:8443/ --scope read --bind-key conn.pem --header)" https://localhost:8443/` prints `"sub": "machine:…"`, `"bound": true`, and a `cnf_jkt`. The same token with a second key's certificate, and an unbound token from `hankoid machine token demo --resource https://localhost:8443/ --scope read --header` with `conn.crt`, both answer 401. With `bound_tokens` off, `--bind-key` fails with `invalid_request`.
- [ ] The same demo, headless: `TestBoundMachineTokenDemo` in `e2e` runs hankoid against `HANKOID_TEST_DATABASE_URL` with a fake Hanko, starts `examples/whoami --require-cnf`, enrolls and approves as in `TestMachineEnrollmentDemo`, gets a token bound to a generated Ed25519 key, and checks that `whoami` accepts it over TLS with that key's certificate and refuses it with another key's, and refuses an unbound token. Runs with `go test ./e2e -run TestBoundMachineTokenDemo -v`.
- [ ] A valid request with an Ed25519 or a P-256 bound key returns a token whose `cnf.jkt` is the key's thumbprint, with every other claim as for an unbound token and `token_type: Bearer`: `TestMachineTokenBound` in `oidc`.
- [ ] Each row of the Errors table, plus a proof reused with a fresh assertion, a proof signed by the machine key, a client assertion presented as the proof, a proof presented as the assertion, and the machine's own failures reported before proof errors: `TestMachineTokenBoundRefusals` in `oidc`.
- [ ] `bound_tokens` is refused without `machines.enabled`, and discovery advertises `hankoid_bound_tokens_supported` only when it's on: `TestBoundTokensConfig` in `oidc`.
- [ ] Introspection and `Authenticate` report `cnf` and `KeyThumbprint` for bound tokens and nothing for unbound, user, and device tokens: `TestIntrospectBoundToken` in `oidc`.
- [ ] `BindKey` builds a proof over the assertion's `jti`, `--bind-key` reads Ed25519 and P-256 PKCS#8 PEM, and the cache keeps tokens for different bound keys apart: `TestTokenBindKey` in `machine`.

## Implementation

1. Config and discovery: `oidc.machines.bound_tokens`, its startup check, and `hankoid_bound_tokens_supported`.
2. Token endpoint: parse and check `cnf_jwk` and `cnf_proof` after machine authentication, and add `cnf` to the token.
3. `Principal.KeyThumbprint` and `cnf` in introspection.
4. `machine.BindKey` and `hankoid machine token --bind-key`.
5. `examples/whoami --require-cnf`, the `whoami-tls` compose service and demo config, `TestBoundMachineTokenDemo`, and the spec, including the resource contract.

## Open issues

- Should a resource be able to require bound tokens, for example `oidc.resources[].require_cnf`, so hankoid refuses unbound tokens for its audience at issue and reports them inactive at introspection? It doesn't stop a thief with the machine key, who can bind their own key, but it stops an unbound token leaking from a careless client.
- Should a bound token's lifetime be shorter than `access_token_ttl`, or capped by a per-resource setting?
