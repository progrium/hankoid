---
slug: resource-grants
title: Path-scoped grants and grant-bound machine tokens
status: draft
created: 2026-12-01
authors: [progrium]
depends: [approvals, machine-revocation, http-gateway]
areas: [oidc, approvals, gateway, machines, storage, cli]
branch: []
---

# Proposal: Path-scoped grants and grant-bound machine tokens

## Abstract

Extend the grants that [approvals](approvals.md) creates in two ways. First, an action on a resource can be configured as path-scoped, so a request asks for it on one path under a configured prefix, the approver sees that path, and the grant covers only that subtree. Second, an enrolled machine can turn an active grant into a short-lived access token with the `client_credentials` grant it already uses, by adding RFC 9396 `authorization_details` and `resource` to the token request; hankoid finds the machine's active grant that covers what was asked and issues a token carrying those details, expiring no later than the grant. There are no new grant types. Tokens stay bearer tokens, revocation is introspection plus short lifetimes, and the grant row stays the source of truth. The gateway's HTTP routes learn to accept machines that opt in, and to enforce path-scoped grants, so the reference resource is a gateway route: a build machine may write `/outputs/build-42` for a few minutes, is refused on a sibling directory, and is refused everywhere once the grant expires.

## Background

[approvals](approvals.md) lets a signed-in device or an enrolled machine ask for actions on a resource for a bounded time, has an eligible person approve or narrow the exact request, and completes it into a row in `oidc_approval_grants`. The gateway enforces that row for devices on routes with `require_grant`, and introspection reports it as `hankoid_grants` for other resources. A grant is deliberately not a token.
Two things are missing for the cases people actually want grants for, such as a build agent writing its own output directory or a script fixing one page of a wiki:

- **Actions are all or nothing on a resource.** `write` on a resource means every path the route serves. There's no way to approve "write, but only under `/outputs/build-42`", so either the approver grants far more than the task needs or the operator splits the service into many resources.
- **Machines can't use a grant anywhere.** [machine-revocation](machine-revocation.md) has the gateway refuse every machine principal, because a 9P `uname` comes from a user. A machine's grant is visible through introspection, but only to a resource that introspects every request and understands `hankoid_grants`. A resource that verifies tokens locally, which is what [machine-enrollment](machine-enrollment.md)'s tokens are built for, never sees the grant at all.

[machine-enrollment](machine-enrollment.md) already gives machines `client_credentials` with `private_key_jwt`, one `resource` per token, 5-minute `at+jwt` tokens, and no refresh tokens. That's the issuance path this builds on.

Goals:

- An approver can grant an action on one path subtree, and nothing outside it is reachable through that grant.
- A machine with an active grant gets a token that says exactly what the grant allows, by asking the token endpoint it already uses.
- No token outlives its grant, and ending a grant stops new tokens and gateway requests at once.
- The gateway enforces path-scoped grants for HTTP routes, for devices and for machines that a route opts in.
- A scripted demo proves an allowed write, a denied sibling, and denial after expiry.

Non-goals: new OAuth grant types, DPoP or any other sender-constrained token, 9P channel binding and machines on 9P routes, a revocations feed for grants and live revalidation of open connections, token exchange, grant-bound tokens for devices, automatic grants without a human decision, a policy language, and detail types other than paths. See Rationale and Open issues.

## Proposal

### Path-scoped actions

An action in a resource's `approvals.actions` is either a label, as [approvals](approvals.md) defines, or a mapping with a label and a path prefix:

```yaml
oidc:
  resources:
    - id: builds
      audience: http://localhost:8080/apps/builds
      allow_machines: true
      approvals:
        approvers: {users: [bob@example.com]}
        actions:
          read: Read build outputs            # a plain action, as in approvals
          write:                              # new form: a path-scoped action
            label: Write build outputs
            path_prefix: /outputs/
        max_duration: 15m
```

- A path-scoped action can only be asked for on a path, and a plain action never takes one. Mixing them up is 400 `invalid_details`.
- `path_prefix` starts and ends with `/`, and is at most 128 bytes. Startup refuses a prefix that isn't a canonical path (below) followed by `/`.
- A route's `require_grant` may list a path-scoped action like any other; the gateway then also checks the path (below).

### Asking for a path

`POST /oidc/approvals` from [approvals](approvals.md) takes `authorization_details` as an alternative to `actions`, in the RFC 9396 shape, with one detail type, `hankoid_path`:

```json
{
  "type": "resource_grant",
  "resource": "http://localhost:8080/apps/builds",
  "authorization_details": [
    {"type": "hankoid_path", "actions": ["write"], "path": "/outputs/build-42"}
  ],
  "duration_seconds": 300,
  "reason": "Upload build 42"
}
```

- A body has `actions` or `authorization_details`, never both, or it's 400 `invalid_details`. `authorization_details` has at most 8 entries. Each entry has exactly `type`, `actions` (a non-empty set of path-scoped actions of the resource), and `path`; `locations`, `datatypes`, and any other RFC 9396 field are refused, since the resource is already the request's `resource`.
- `path` must be canonical: it starts with `/`, is at most 256 bytes of printable ASCII, has no `%`, `\`, `?`, or `#`, no empty, `.`, or `..` segments, and no trailing `/`. It must lie under every listed action's `path_prefix`: the prefix without its trailing slash, or anything below it. hankoid refuses a path that isn't canonical rather than canonicalizing it, so what the approver sees is byte for byte what was asked.
- The canonical stored request sorts entries by path and their actions by name, and merges entries with the same path. Idempotency, hashing, and immutability are exactly as [approvals](approvals.md) defines; the hash [trusted-devices](trusted-devices.md) signs covers the details too.
- A grant **covers** a path `p` when `p` equals the grant's path or starts with the grant's path followed by `/`. `/outputs/build-42` covers `/outputs/build-42/log.txt`, and doesn't cover `/outputs/build-420` or `/outputs/build-43`.

### Deciding a path

The confirm screen at `/account/approvals/{id}`, and any authenticator showing the request, lists each entry as its action labels followed by the path in monospace, under the heading "Only under", for example "Write build outputs, only under `/outputs/build-42`".
Narrowing keeps the rules from [approvals](approvals.md) and extends them to entries: the approver can untick actions within an entry and remove whole entries, but can't edit a path, add one, or move one. At least one action in one entry must remain. The decision form posts the remaining entries exactly. The [trusted-devices](trusted-devices.md) challenge's `decision` carries `authorization_details` in place of `actions` for such a request, and its checks before signing compare it the same way.
Completion stores the approved entries on the grant, in `oidc_approval_grants.details`. Completion's rechecks gain one: every approved path still lies under its action's current `path_prefix`, and entries that don't are dropped, ending the request `cancelled` with `policy_changed` if none remain.

### Grant-bound machine tokens

A machine with an active grant gets a token for it from `POST /oidc/token`, with the `client_credentials` grant and `private_key_jwt` authentication [machine-enrollment](machine-enrollment.md) defines, and RFC 9396's `authorization_details` parameter:

```http
POST /oidc/token
Content-Type: application/x-www-form-urlencoded

grant_type=client_credentials
&client_id=machine%3A018f0a00-0000-7000-8000-000000000001
&client_assertion_type=urn%3Aietf%3Aparams%3Aoauth%3Aclient-assertion-type%3Ajwt-bearer
&client_assertion=<JWT>
&resource=http%3A%2F%2Flocalhost%3A8080%2Fapps%2Fbuilds
&authorization_details=%5B%7B%22type%22%3A%22hankoid_path%22%2C%22actions%22%3A%5B%22write%22%5D%2C%22path%22%3A%22%2Foutputs%2Fbuild-42%22%7D%5D
```

- The details are parsed with the same rules as the request body above. A plain action is asked for with an entry without `path`: `{"type": "hankoid_action", "actions": ["read"]}`, for grants made with `actions`.
- `scope` becomes optional when `authorization_details` is present. When both are present, the scopes are checked against the machine's effective permissions exactly as today, and the details against grants.
- hankoid authenticates the machine and rechecks everything [machine-revocation](machine-revocation.md) checks at issuance, then looks for one active grant held by this machine on this resource that covers every entry asked for: each asked action is in the grant entry's actions, and each asked path is covered by the grant entry's path. The newest such grant wins. hankoid never widens, narrows, or substitutes what was asked for: if no single grant covers it all, the answer is 400 `invalid_authorization_details`, RFC 9396's error, with `error_description` "no active grant covers the requested details".
- It also rechecks the resource's current config, as completion does: the resource still has an `approvals` block, every asked action still exists, and every path is still under its prefix.
- The answer is the usual token response plus `authorization_details`, echoing what was granted, which is exactly what was asked. There's still no refresh token.

The token is an `at+jwt`, as for any machine token, with two more claims:

```json
{
  "iss": "http://localhost:8080/oidc",
  "sub": "machine:018f0a00-0000-7000-8000-000000000001",
  "client_id": "machine:018f0a00-0000-7000-8000-000000000001",
  "principal_type": "machine",
  "aud": "http://localhost:8080/apps/builds",
  "authorization_details": [
    {"type": "hankoid_path", "actions": ["write"], "path": "/outputs/build-42"}
  ],
  "hankoid_grant": "gr_5m2k8q0v1x3c",
  "iat": 1796032800,
  "exp": 1796033100,
  "jti": "…"
}
```

- `exp` is the earlier of `iat + access_token_ttl` and the grant's `expires_at`. A token request in a grant's last seconds gets a token that lives only that long; a grant that has expired, ended, or that belongs to a revoked machine gets none.
- A machine can ask for as many tokens as it likes while the grant is active, each fresh and each bounded the same way. Asking never extends the grant.
- `scope` is present only if it was asked for. A resource that authorizes by scope alone sees no scope on a details-only token, so it can't mistake one for broad authority.

Device tokens don't change: a device's grants stay enforced by the gateway's live lookup and reported by introspection, as [approvals](approvals.md) defines. See Open issues.

### Introspection

For a token with `hankoid_grant`, `POST /oidc/introspect` is `active: true` only while the grant is active and still covers the token's details under the resource's current config, and otherwise `active: false`, on top of every check [machine-revocation](machine-revocation.md) makes. An active answer adds `authorization_details` and `hankoid_grant`.
That's the whole revocation story, the same one machine-revocation chose: ending a grant stops new tokens at once and makes old ones inactive at introspection at once, and a resource that only verifies locally accepts an old token until its `exp`, which is at most `access_token_ttl` (5 minutes by default) and never past the grant's expiry. There's no revocations feed for grants and no revalidation of open connections; a resource that needs faster cut-off introspects per request.

### Machines on HTTP routes

An HTTP route may opt in to machines:

```yaml
gateway:
  http_routes:
    - resource: builds
      backend: http://127.0.0.1:5650
      allow_machines: true            # new, default false; needs the resource's allow_machines
      require_grant:
        write: [PUT, POST, DELETE]
```

- Startup refuses `allow_machines: true` on a route whose resource doesn't have `allow_machines: true`, and, as [machine-revocation](machine-revocation.md) already does, refuses a 9P route on an `allow_machines` resource. The startup check that refuses any gateway route on an `allow_machines` resource is narrowed to 9P routes, so an HTTP route without `allow_machines: true` on such a resource still refuses machines.
- On a route with `allow_machines: true`, a machine bearer token that `Provider.Authenticate` accepts for the route's resource passes authentication. The route's `access` rule is about users and doesn't apply to machines; the machine's owner approving the resource at enrollment is the machine's equivalent. Methods not under `require_grant` then go through.
- A gated method from a machine needs a grant-bound token whose `authorization_details` cover the method's action and the request's path, and whose `hankoid_grant` is still active in the database, checked with one indexed read per request, never cached. A plain machine token on a gated method is refused even if the machine holds a grant, so the token a machine presents always says what it's using.
- Machine requests never get the route's `identity.headers`, whose templates name a user. The backend gets `X-Hankoid-Auth: bearer`, `X-Hankoid-Principal-Type: machine`, `X-Hankoid-Machine: {uuid}`, `X-Hankoid-Client: machine:{uuid}`, and on gated methods `X-Hankoid-Grant: {grant id}`. User requests get `X-Hankoid-Principal-Type: user` in addition to today's headers. Like every `X-Hankoid-` header, a client can't send these.

### Paths at the gateway

On a route with `require_grant`, a gated method whose action is path-scoped also checks the path, for devices and machines alike:

1. The request path is taken from the escaped request URI, relative to the route's path: `/apps/builds/outputs/build-42/log.txt` becomes `/outputs/build-42/log.txt`.
2. A request whose escaped path contains a percent-encoded `/`, `\`, or `.`, or a `\`, or an empty, `.`, or `..` segment, is 400 `invalid_path` before any grant is looked up. Other percent-escapes are decoded once. A trailing `/` is dropped for the check.
3. The decoded path must be covered by a grant entry with the method's action: for a machine, in the token's details and in its active grant; for a device, in the active grant the gateway looks up, as [approvals](approvals.md) defines. Otherwise the answer is 403 with `{"error": "approval_required", "resource": "<audience>", "action": "write", "path": "/outputs/build-43/log.txt", "hint": "hankoid approvals request <audience> --action write --path /outputs/build-43"}`. The hint names the request path's parent directory, so a retry asks for no more than the directory being written.
4. The backend gets the path that was checked, re-escaped, never the client's original bytes, so the backend and the gateway can't disagree about which path was authorized.

What a path means past the backend's URL router, such as symlinks, hard links, or renames into another directory, is the backend's business; the gateway confines the URL path and nothing else. The demo backend serves no symlinks, and the Security section says what a real backend must do.

### Ending grants

The ways [approvals](approvals.md) ends a grant (End now, the requester's device being removed) all apply, and revoking a machine, by any path [machine-revocation](machine-revocation.md) defines, now also ends its active grants in the same transaction, with `ended_by` naming the revocation. Its tokens were already refused; this keeps `/account/approvals` honest.

### Commands

```sh
hankoid approvals request http://localhost:8080/apps/builds --machine build1 \
  --action write --path /outputs/build-42 [--duration 5m] [--reason "…"]
#   Asked for: write under /outputs/build-42 on http://localhost:8080/apps/builds for 5m
#   Approve at http://localhost:8080/account/approvals/ar_9d1k…
#   Approved by bob: write under /outputs/build-42 for 5m, until 14:32

hankoid machine token build1 --resource http://localhost:8080/apps/builds \
  --action write --path /outputs/build-42 [--header]
```

- `--path` may repeat, and applies to every `--action` given with it; `--action` without `--path` asks for plain actions. `hankoid approvals request` without `--machine` asks as the signed-in device, and the gateway enforces the path for it the same way.
- `hankoid machine token` with `--action` sends `authorization_details` and, unless `--scope` is also given, no scope. It caches tokens keyed by alias, resource, scopes, and details, never past the token's `exp`. With no covering grant it exits 1, printing the error and the matching `hankoid approvals request` command.
- `approvals.Client.Create` takes details, and the machine client's `Token` gains a variant that takes them.

### Storage

A new migration, numbered after [approvals](approvals.md)' `0004` when this is built, adds `details` (`jsonb`, the canonical approved entries, null for grants made with plain `actions`) to `oidc_approval_grants`. Plain-action grants keep working unchanged: they're read as entries without paths. Nothing else is stored: tokens aren't recorded, and the existing indexes serve the new lookups.
Issuing a grant-bound token logs one line with the machine, resource, grant, and details; tokens and assertions are never logged.

## Rationale

- **Build on approvals' grants, not a second grant model.** [approvals](approvals.md) already has the request, the decision, completion with rechecks, the grant row, ending, the gateway's lookup, and introspection. A second model with its own grants, redemptions, and policy table would duplicate each of those, with two places to end a grant. Adding details to the existing row and a way to present it is the smallest change that gives machines something to present.
- **`client_credentials` with `authorization_details`, not custom grant types.** Two `urn:` grant types, one to redeem a request and one to mint from a grant, would each need a registered URI, client support, and their own error rules. RFC 9396 already defines `authorization_details` at the token endpoint with `client_credentials`, and an error code for it, and the machine is already authenticated there. hankoid looking up the grant itself means the machine never handles a grant ID as if it were a credential.
- **Completion stays on the requester's poll.** The request completes into a grant when the requester polls, as in [approvals](approvals.md); the token endpoint only presents a grant that exists. Redeeming a request at the token endpoint would merge the two and need a recovery rule for a lost token response; here a lost response is recovered by asking for another token.
- **A token, now, for machines.** Approvals rejected tokens because a grant row checked on each use is revocable at once. That still holds at the gateway, which checks the row on every gated request. For other resources the choice is between introspecting on every request, which few resources do, and a token they can verify locally; bounding the token by `access_token_ttl` and the grant's expiry keeps the exposure as small as every other machine token's.
- **Bearer tokens, no DPoP or channel binding yet.** Machine tokens are bearer tokens today, so a sender constraint on grant tokens alone would protect the narrowest token while the machine's broader ones stay bearer. DPoP needs resource-side verification, and 9P needs a channel binding design. Both are better done once, for all machine tokens, in their own proposal.
- **Introspection plus short TTLs, no revocations feed or revalidation.** This is the trim [machine-revocation](machine-revocation.md) made, for the same reasons: refusing new tokens and reporting old ones inactive covers resources that introspect, and the token lifetime bounds the rest. A feed and a revalidation interval can come when a resource holds long machine connections.
- **Paths, not arbitrary detail types.** A general detail-type registry needs resource-supplied validators and semantic subset rules for each type. A path under a configured prefix is one type the gateway can enforce itself, covers the build-output and per-page cases, and needs only string rules. A plain action is expressed as a detail without a path so the token request has one shape.
- **Refuse non-canonical paths instead of canonicalizing.** Canonicalizing would make the approved path differ from what the requester typed and invite disagreements between the gateway's and the backend's normalisation. Refusing leaves one byte-exact path everywhere, and forwarding exactly the checked path closes the gap between check and use.
- **Approvers can't edit paths.** Shortening a path to a deeper one is safe, but it's a new path the requester never asked for, typed under time pressure. Removing an entry or denying is enough for a first version.
- **Machines on HTTP routes, still not on 9P.** A 9P backend needs a user name, and machine-revocation's reason for refusing machines there still holds. An HTTP backend gets headers that say plainly it's a machine, and never the user templates, so it can't mistake one for a user.
- **A plain machine token can't use a grant at the gateway.** The gateway could look up a grant for any machine token, as it does for devices, but then the machine's broad token would carry the grant's authority, and resources outside the gateway would disagree with the gateway about what a token allows.
- **No grant-bound device tokens.** A device's refresh token is long-lived and bound to a client; adding details to refresh requests needs rules for which grants a refreshed token picks up. Devices already work at the gateway, which is where they're used.
- **No automatic grants.** An `allow` outcome without a human is a policy feature with its own risks, and nothing here needs it.

## Compatibility

Additive and off unless configured.
Config: `oidc.resources[].approvals.actions` values may be a mapping with `label` and `path_prefix`; `gateway.http_routes[].allow_machines` is new; machine-revocation's startup check on `allow_machines` resources applies to 9P routes only.
`POST /oidc/approvals` accepts `authorization_details` with `hankoid_path` entries. The token endpoint accepts `authorization_details` on `client_credentials` for machines, makes `scope` optional when it's present, can answer `invalid_authorization_details`, and returns `authorization_details`. Discovery adds `authorization_details_types_supported: [hankoid_path, hankoid_action]` when approvals are enabled. Machine tokens may carry `authorization_details` and `hankoid_grant`.
Introspection adds `authorization_details` and `hankoid_grant` for grant-bound tokens.
The gateway: HTTP routes may accept machines, add `X-Hankoid-Principal-Type` to every request and the machine headers to machine requests, answer 400 `invalid_path`, and include `path` in `approval_required`. Routes without path-scoped actions or `allow_machines` behave exactly as before. 9P routes don't change.
Revoking a machine ends its grants. One migration adds `oidc_approval_grants.details`.
`hankoid approvals request` gains `--path`, `hankoid machine token` gains `--action` and `--path`.

## Security

What's new: an approver can grant an action on a path subtree; a machine with an active grant can get tokens carrying it, and use gated methods of an opted-in HTTP route within it; and a machine can reach ungated methods of an HTTP route whose resource its owner approved.

- **Path escapes at the gateway:** encoded separators and dots, backslashes, and dot segments are refused, not normalised; the covered-by rule requires a `/` boundary, so `/outputs/build-42` doesn't cover `/outputs/build-420`; and the backend receives exactly the checked path.
- **Path escapes past the gateway:** the gateway can't see symlinks, hard links, renames, or a backend that maps URLs onto the filesystem differently. A backend that serves files must resolve the target itself without following links out of the directory (for example with `openat2` and `RESOLVE_BENEATH`), or refuse links; the spec will say so beside the `X-Hankoid-Grant` header. hankoid's promise is about URL paths only.
- **Expansion:** a token covers only what was asked, and only if one active grant covers all of it; approvers can only remove; completion and issuance recheck config, which can only remove.
- **Outliving the grant:** a token's `exp` never passes its grant's expiry, introspection is inactive once the grant ends, the gateway checks the grant row on every gated request, and revoking the machine ends its grants.
- **Bearer theft:** a stolen grant-bound token is usable until its `exp`, at most `access_token_ttl`, within its details, on one audience. That's narrower than the machine's own tokens, which are bearer too.
- **Confusing machines with users:** machine requests never get user identity headers, `access` rules don't admit them, 9P still refuses them, and every request now names its principal type.
- **Scope-only resources:** a details-only token has no `scope`, so a resource that checks scopes refuses it instead of reading it as broad access.
- **Prompt spam and spoofing** are unchanged from [approvals](approvals.md): a machine needs `request_grant` from its owner to ask at all.

## Done criteria

- [ ] Demo: write one build's outputs and nothing else, in `demo/README.md`. It builds on the [approvals](approvals.md) and [machine-enrollment](machine-enrollment.md) demos. `demo/hankoid.yaml` adds resource `builds` at `http://localhost:8080/apps/builds` with `allow_machines: true`, an `approvals` block with action `write` ("Write build outputs", `path_prefix: /outputs/`), approvers `{users: [bob@example.com]}` and `max_duration: 15m`; a machine profile `build-agent` with `builds: [request_grant]`; and an HTTP route for `builds` to `demo/whoami` with `allow_machines: true` and `require_grant: {write: [PUT, POST, DELETE]}`. `demo/whoami` also echoes the path and `X-Hankoid-Principal-Type`, `X-Hankoid-Machine`, and `X-Hankoid-Grant`.
  - **Setup:** the demo README's setup, alice and bob registered as in the approvals demo, and `hankoid machine enroll --issuer http://localhost:8080/oidc --profile build-agent --name build1 --permission builds:request_grant`, approved by alice.
  - **Walkthrough:**
    1. `T=$(hankoid machine token build1 --resource http://localhost:8080/apps/builds --scope request_grant --header)`; `curl -s -H "$T" http://localhost:8080/apps/builds/outputs/` prints `method=GET principal=machine machine=…`. `curl -s -X PUT -H "$T" --data hi http://localhost:8080/apps/builds/outputs/build-42/log.txt` is 403 `approval_required` with `"path":"/outputs/build-42/log.txt"`.
    2. `hankoid approvals request http://localhost:8080/apps/builds --machine build1 --action write --path /outputs/build-42 --duration 2m --reason "Upload build 42"` prints the link and waits. In bob's window the page shows build1 and its owner alice, "Write build outputs, only under `/outputs/build-42`", and 2 minutes. Bob approves.
    3. In a second terminal, before bob approves, `hankoid machine token build1 --resource http://localhost:8080/apps/builds --action write --path /outputs/build-42` exits 1 with `invalid_authorization_details`. After the approval it succeeds; with `G` set to its `--header` output, the PUT to `/outputs/build-42/log.txt` prints `method=PUT path=/outputs/build-42/log.txt principal=machine grant=gr_…`.
    4. The same token on `/outputs/build-43/log.txt`, `/outputs/build-420/log.txt`, and `/outputs/build-42/..%2Fbuild-43/log.txt` is 403, 403, and 400 `invalid_path`. `hankoid machine token build1 … --action write --path /outputs/build-43` exits 1 with `invalid_authorization_details`. `$T`, the plain token, is 403 on `/outputs/build-42/log.txt` even with the grant active.
    5. `curl -s -u builds:$SECRET -d token=<G's token> http://localhost:8080/oidc/introspect` shows `active: true`, the details, and the grant.
    6. Wait for the grant to expire. The PUT with `G` is 401 (its `exp` was the grant's), a new token request exits 1 with `invalid_authorization_details`, introspection says `active: false`, and the GET with a fresh plain token still works.
    7. Repeat steps 2 and 3, then have bob click **End now**: the next PUT with the new token is 403 `approval_required`, and introspection says `active: false` at once, before the token's `exp`.
- [ ] Scripted: `TestResourceGrantsDemo` in `demo` runs the walkthrough headless against `HANKOID_TEST_DATABASE_URL`, with bob signed in through the admin API and deciding through the same form POST the page makes, and with a 3-second grant in place of 2 minutes for the expiry step. Runs with `go test ./demo -run TestResourceGrantsDemo -v`.
- [ ] Config: path prefixes that aren't canonical or don't end in `/`, an action with both forms, `allow_machines` on a route whose resource lacks it, and a 9P route on an `allow_machines` resource: `TestResourceGrantsConfig` in `oidc`.
- [ ] Requests with details: non-canonical paths, paths outside the prefix, plain actions with a path and path-scoped actions without one, both `actions` and details, unknown RFC 9396 fields, more than 8 entries, sorting and merging into the canonical form, and idempotency across equivalent bodies: `TestApprovalPathDetails` in `oidc/approvals`.
- [ ] Narrowing with details: removing actions and entries is allowed, editing, adding, or moving a path is refused, and completion drops entries whose path left the prefix: `TestApprovalPathNarrowing` in `oidc`.
- [ ] Token issuance: a covering grant gives a token with the asked details and `hankoid_grant`, `exp` capped at the grant's expiry, no scope unless asked; no grant, a grant covering only part, another machine's grant, an ended or expired grant, a revoked machine, a removed action, and a path moved out of the prefix are `invalid_authorization_details` or `invalid_client`; tokens never extend the grant: `TestGrantBoundTokens` in `oidc`.
- [ ] Introspection of grant-bound tokens follows the grant and config, and only the resource's own credentials can introspect them: `TestIntrospectGrantBoundTokens` in `oidc`.
- [ ] Gateway paths: covered and uncovered paths, the `/` boundary, encoded separators, dots, and backslashes, dot segments, the forwarded path equal to the checked one, and devices held to path-scoped grants the same way: `TestHTTPGrantPaths` in `gateway`.
- [ ] Gateway machines: refused on routes without `allow_machines`, ungated methods allowed with it, gated methods need a grant-bound token covering the request and an active grant, a plain token is refused on gated methods, machine headers are set and user templates aren't, and client-sent `X-Hankoid-` headers never reach the backend: `TestHTTPMachines` in `gateway`.
- [ ] Revoking a machine ends its grants in the same transaction: `TestMachineRevokeEndsGrants` in `oidc`.
- [ ] Commands: `approvals request --path` and `machine token --action --path`, the cache keyed by details and never past `exp`, and exit 1 with the hint when no grant covers: `TestResourceGrantsCommands` in `cmd/hankoid`.

## Implementation

1. Config: the mapping form of actions, `path_prefix`, route `allow_machines`, and the narrowed startup check.
2. Details in `oidc/approvals`: parsing, canonical form, covered-by, narrowing, the completion recheck, and the migration adding `details`.
3. The confirm screen's "Only under" rows and the decision form's entries.
4. Token issuance with `authorization_details`, the grant lookup and rechecks, the claims, discovery, and introspection.
5. The gateway: machines on HTTP routes and their headers, path extraction and refusal, path checks for devices and machines, and forwarding the checked path.
6. Revoking a machine ends its grants.
7. `--path` and `--action` in the commands, and the Go clients.
8. The demo config, `demo/whoami` changes, the walkthrough, and `TestResourceGrantsDemo`.

## Open issues

- Should device tokens be able to carry grant details, through `authorization_details` on the refresh grant, for resources outside the gateway that verify locally?
- Should an approver be able to narrow a path to a deeper one?
- Sender-constrained machine tokens (DPoP for HTTP, a channel binding for 9P) for every machine token, not just grant-bound ones: a separate proposal.
- Is `access_token_ttl` the right cap for grant-bound tokens, or should a resource be able to ask for a shorter one?
