---
slug: approvals
title: Human approval of temporary resource grants
status: draft
created: 2026-12-01
authors: [progrium]
depends: [http-gateway, machine-revocation]
areas: [oidc, approvals, gateway, account, storage, cli]
branch: []
---

# Proposal: Human approval of temporary resource grants

## Abstract

Add an approval engine to the provider: a requester that already holds a token for a resource asks for more authority on it for a short time, an eligible person approves or denies the exact request in the browser, and the request completes into a time-limited grant that the resource enforces. A request is immutable, has one decision and one completion, and the consumer rechecks policy before anything takes effect. Who may approve is configured per resource. The first type is `resource_grant`, and its first consumer is the [http-gateway](http-gateway.md): an HTTP route can require a grant for some methods, so a signed-in CLI can read a service freely but needs a second person's approval, valid for minutes, before it can change anything. Requesters are signed-in devices and enrolled machines. Decisions are made at `/account/approvals`, on a confirm screen built like `/device`'s, and requesters poll. No decision ever mints a token.

## Background

hankoid answers one authorization question today: is this principal allowed at all? A client's `access` rule, a route's `access` rule, and a machine profile decide it once, at sign-in, enrollment, or connection, and the answer holds until a device is removed or a machine is revoked ([spec/oidc.md](../spec/oidc.md), [machine-revocation](machine-revocation.md)).
It has no way to say "not now, but ask". An operator who wants a CLI to read an internal service all day but write to it only after someone else agrees, for a few minutes, has to either give the device write access permanently or keep a second, separate credential and hand it out by hand.
The human step itself already exists twice. [device-sign-in](device-sign-in.md) has a person approve a device at `/device` after a fresh passkey sign-in, with a CSRF-protected confirm screen and a polling client. [machine-enrollment](machine-enrollment.md) reuses that page to approve a machine. Both are one-off flows, each with its own table, codes, and redemption, and neither is about a request made by a principal that is already signed in.
The [http-gateway](http-gateway.md) authenticates every request on its own, checks the route's access rule, and passes identity headers to a backend that does no authentication itself. That makes it the natural place to enforce a short-lived grant: it already sees every request, by method, with a verified principal.

Goals:

- A requester asks for specific actions on a specific resource for a bounded time, and gets them only after a person who is allowed to approve says yes.
- Who may approve is explicit config per resource, never chosen by the requester.
- The decision is on an immutable, canonical request, is recorded once, and is visible later.
- A grant is not a token. It expires, can be ended early, and is checked by the consumer on every use.
- One real consumer, so the whole thing can be demoed end to end.

Non-goals: approving user sign-in to a client (`user_authentication`, which is CIBA), approving one specific administrative operation (`admin_operation`), mobile apps, signed decisions, push notifications, server-sent events, binding messages and number matching, multi-party quorum, and issuing tokens from a grant. See Open issues for the types left for later.

## Proposal

### Concepts

| Concept | What it is |
|---|---|
| Request | An immutable ask, `ar_<random>`: type, requester, resource, details, duration, and a reason. Has a state and a revision. |
| Requester | The principal that made it, taken from the bearer token: a user on a device (`sub` + `did`) or a machine (`machine:<uuid>`). |
| Approver | A signed-in Hanko user who passes the resource's `approvers` rule at the moment they decide. |
| Decision | Approve (possibly narrowed) or deny. One per request; the first valid one wins. |
| Grant | What an approved `resource_grant` completes into: a principal, a resource, actions, and an expiry. Not a credential. |
| Type | Trusted server code that validates a request's details, renders them, resolves approvers, checks narrowing, and completes. Not configurable from outside. |

### Request types

| Type | Approves | Completes into | Registered |
|---|---|---|---|
| `resource_grant` | Actions on one resource, for a duration | A row in `oidc_approval_grants`, enforced by the resource's consumer | When `oidc.approvals.enabled` is true |
| `hankoid_test` | Arbitrary small JSON | A receipt stored on the request, no other effect | Only by Go test code, through `approvals.RegisterTestType`; no config or flag enables it in a binary |

A request for any other type is 400 `unsupported_type`.

### Configuration

```yaml
oidc:
  store: postgres
  approvals:
    enabled: true
    request_ttl: 5m                 # how long a request can wait for a decision
    redeem_window: 5m               # how long an approved request can wait for its requester, capped by request_ttl
    poll_interval: 3s
    max_pending_per_requester: 10
  resources:
    - id: wiki
      audience: http://localhost:8080/apps/wiki
      approvals:                    # new; without it, no grant can be asked for on this resource
        approvers: {organization: staff, roles: [ops]}   # an access rule; required
        actions:                    # what can be asked for, with the words the approver sees
          write: Change pages
        max_duration: 15m           # the longest grant an approver can give; default 15m
        self_approval: false        # may the requesting user approve their own request; default false
gateway:
  http_routes:
    - resource: wiki
      backend: http://wiki.internal:3000
      access: {organization: staff}
      require_grant:                # new; methods that need an active grant for an action
        write: [POST, PUT, PATCH, DELETE]
```

- `approvals.approvers` is the same shape as every other access rule, and an empty rule admits nobody, so a resource can't accidentally let anyone approve.
- `actions` maps an action ID (lowercase letters, digits and `_`) to a label of at most 64 characters. The label is shown to approvers and is never taken from a request.
- Startup checks: `oidc.approvals.enabled` needs `store: postgres`; durations are positive, `redeem_window` is at most `request_ttl`, `max_duration` is at most 24 hours; `max_pending_per_requester` is at least 1; every `approvals` block has a non-empty `approvers` rule and at least one action; every action in a route's `require_grant` exists in its resource's `approvals.actions`; and a method is listed under at most one action per route.
- Without `oidc.approvals` or without any `approvals` block, nothing changes. A route with `require_grant` while approvals are disabled is a startup error, not a route that silently refuses.

### Approver resolution

Approvers are resolved by the resource, never by the request:

1. The request names a resource. Its `approvals.approvers` rule is the only source of eligibility.
2. Eligibility is evaluated live, against Hanko, when an approver lists, opens, or decides a request. Nothing is assigned or stored ahead of time, so a person added to `ops` can decide requests already pending, and one removed can't.
3. The requesting user is excluded unless `self_approval` is true. For a machine requester, its owner counts as the requesting user, so an owner can't approve their own machine's request either unless `self_approval` is true.
4. A request whose resource has no eligible approver still gets created and simply expires; hankoid doesn't scan Hanko to predict it.

### Requester credentials

The request API is authenticated with a bearer access token whose audience is the resource being asked about. Holding a token for a resource is the precondition for asking for more on it; the API never takes a requester ID from the body.

| Credential | Accepted when | Requester |
|---|---|---|
| Device access token ([device-sign-in](device-sign-in.md)) | `Provider.Authenticate` accepts it for the resource's audience (device active, client allowed), and the user passes the gateway route's `access` rule if the resource has one | `sub` and `did`, with the device's name and client |
| Machine access token ([machine-enrollment](machine-enrollment.md)) | `Provider.Authenticate` accepts it as [machine-revocation](machine-revocation.md) defines (machine active, resource has `allow_machines: true`), and the token's scope includes `request_grant` | `machine:<uuid>`, with the machine's name and owner |

- Device tokens need no extra scope: the device's client and the route's `access` rule already say this user may use this resource through it, and asking is not acting.
- Machine tokens need `request_grant` among their scopes for that resource, which an owner approves at enrollment like any other scope, so a machine can only ask people for things if its owner allowed that.
- A browser session can't create requests in this proposal; see Open issues.
- Today's gateway refuses machine principals ([machine-revocation](machine-revocation.md)), so a machine's grant has no consumer at the gateway. It's reported through introspection instead (below), for resources that follow the machine resource contract.

### Endpoints

All take and return JSON, over HTTPS or loopback HTTP, with `Cache-Control: no-store`.

| Method and path | Who | Does |
|---|---|---|
| `POST /oidc/approvals` | requester, bearer | Create a request |
| `GET /oidc/approvals/{id}` | the same requester, bearer | State; completes an approved request (below) |
| `POST /oidc/approvals/{id}/cancel` | the same requester, bearer | Cancel a pending or approved request |
| `GET /account/approvals` | Hanko session | Page: requests you may decide, then your recent decisions and active grants |
| `GET /account/approvals/{id}` | eligible approver, or the requesting user | Page: the confirm screen, or read-only for the requester |
| `POST /account/approvals/{id}/decision` | eligible approver, same-origin, CSRF | Approve (optionally narrowed) or deny |
| `POST /account/approvals/grants/{id}/end` | an eligible approver for its resource, or the requesting user, same-origin, CSRF | End an active grant now |

The bearer endpoints sit under `/oidc` beside the other provider endpoints, and the account pages beside `/account/devices`. Discovery adds `hankoid_approvals_endpoint` when approvals are enabled.

**Create.** `POST /oidc/approvals`, with an optional `Idempotency-Key` header (at most 64 characters):

```json
{
  "type": "resource_grant",
  "resource": "http://localhost:8080/apps/wiki",
  "actions": ["write"],
  "duration_seconds": 600,
  "reason": "Fix the broken install page"
}
```

- `resource` must be the audience of the token presented and of a resource with an `approvals` block, or 400 `invalid_target`. `actions` must be a non-empty subset of its `actions`, and `duration_seconds` positive and at most `max_duration`, or 400 `invalid_details`. Unknown fields are refused. `reason` is at most 200 characters of plain text. Bodies over 8 KB are refused.
- The server builds the canonical request (type, requester, resource ID, sorted actions, duration, reason), stores it with its SHA-256, and never changes it.
- The same requester sending the same `Idempotency-Key` with the same canonical body gets the existing request back (200); with a different body, 409 `conflict`. Without the header, each call creates a new request.
- More than `max_pending_per_requester` pending requests is 429 `rate_limited`, and creation is limited per requester and per IP, 10 a minute.
- The answer, 201:

```json
{
  "id": "ar_3fq8v2k1m9x0",
  "state": "pending",
  "revision": 1,
  "expires_in": 300,
  "interval": 3,
  "approval_uri": "http://localhost:8080/account/approvals/ar_3fq8v2k1m9x0"
}
```

The ID isn't a secret or a credential: knowing it lets nobody decide or see anything they couldn't already. The requester passes `approval_uri` to an approver however it likes; hankoid sends no notifications.

**State.** `GET /oidc/approvals/{id}` answers `id`, `state`, `revision`, `expires_in`, `interval`, and, once decided, `decided_at`, the approved `actions` and `duration_seconds` (which may be narrower than asked), and for a completed `resource_grant`, `grant: {id, expires_at}`. Polling sooner than `interval` is 429 `slow_down`, and the interval grows by 3 seconds for that request. A request that isn't the requester's, or doesn't exist, is 404, the same for both.

**Completion.** The first `GET` by the requester after approval completes the request, in one transaction that locks the request row:

1. Recheck the requester: the token still authenticates, the device or machine is active, and the user still passes the route's `access` rule.
2. Recheck the resource: it still has an `approvals` block, and every approved action is still in it, with a duration within `max_duration`. Actions removed from config since are dropped; if none remain, the request ends `cancelled` with reason `policy_changed`.
3. Recheck the approver: the decider still passes `approvers`, unless they've since been removed from Hanko, in which case the request ends `cancelled` with `policy_changed`.
4. Insert the grant, expiring `duration_seconds` from now, and set the request `completed` with its grant ID.

Polling never consumes a decision before the requester asks; retries after completion return the same grant and never extend it.

### States

```mermaid
stateDiagram-v2
    [*] --> pending
    pending --> approved: eligible approver approves
    pending --> denied: eligible approver denies
    pending --> expired: request_ttl passes
    pending --> cancelled: requester cancels
    approved --> completed: requester polls and every recheck passes
    approved --> expired: redeem_window passes
    approved --> cancelled: requester cancels, or a recheck fails
    completed --> [*]
    denied --> [*]
    expired --> [*]
    cancelled --> [*]
```

Every transition locks the request row, checks the revision and deadline, and increments the revision, so it's a compare-and-set that holds across replicas. Expiry is checked on every read and mutation; the cleanup sweep only tidies. Request lifetime, redemption window, and grant lifetime are separate clocks, measured with the database's time.

### Deciding

`/account/approvals` is a server-rendered page with plain forms, like `/account/devices`. It lists pending requests the signed-in user may decide, newest first, then the last 30 days of requests they decided and their own requests, and active grants with an **End now** button.
`/account/approvals/{id}` reuses the `/device` confirm screen's layout, freshness, and CSRF rules:

- Deciding needs a sign-in from the last `oidc.device.max_auth_age`; otherwise it redirects to `/signin?fresh=1` and comes back.
- It's titled **Approve access**. It shows the resource's name, the requester (user and device name and client, or machine name and owner), the actions by their configured labels, the duration, when the request expires, where it came from next to the approver's own IP, and the reason under the heading "They say", as the requester's words rather than a fact.
- The approver can untick actions and pick a shorter duration, but not add actions or lengthen it, and must leave at least one action. **Deny** is the default button.
- The form posts the request's `revision`, the decision, and the exact narrowed actions and duration, with the double-submit token. A stale revision or a request decided in the meantime is 409 and the page shows what happened; an expired one is 410; a request the user may not decide is 404.
- The requesting user who opens the link sees the same page read-only, with "Waiting for someone in {approver description} to decide", where the description is generated from the rule (for example "ops in staff").

### The gateway as consumer

For an HTTP route with `require_grant`, after authentication and the route's `access` rule ([http-gateway](http-gateway.md)), a request whose method is listed under an action also needs an active grant for that action on the route's resource, held by the same principal:

- For a device token, the grant's `sub` and `did` must both match, so a grant made for one device can't be used by another device of the same user.
- A session-authenticated request on a gated method is refused, because a browser has no device to bind a grant to.
- The lookup is one indexed read per gated request, never cached, so ending a grant takes effect on the next request on every instance. A database error fails closed with 503.
- Without a grant the answer is 403 with `{"error": "approval_required", "resource": "<audience>", "action": "write", "hint": "hankoid approvals request <audience> --action write"}`.
- With one, the request goes through, and the gateway adds `X-Hankoid-Grant: {grant id}` to the identity headers, so the backend can log which approval let it through. Like the other `X-Hankoid-` headers, a client can't send it.
- Removing the device ends its grants, in the same transaction that removes it.

Methods not listed under any action are unaffected.

### Grants through introspection

`POST /oidc/introspect` gains `hankoid_grants` for an active token whose resource has an `approvals` block: the actions the token's principal currently holds a grant for on that resource, with each grant's ID and expiry. A resource that introspects can enforce grants the same way the gateway does; one that only verifies tokens locally sees no grants. This is how a machine's grants reach a resource while the gateway refuses machines.

### Engine contract

A Go package, `oidc/approvals`, used by the provider and the gateway:

```go
type Type interface {
    Name() string
    Validate(raw json.RawMessage, r Requester) (Details, error) // canonicalises; unknown fields are an error
    Approvers(d Details) frontend.AccessRule                    // eligibility, from config
    Narrow(asked, approved Details) error                       // approved must be within asked
    Display(d Details) Display                                  // trusted labels for the confirm screen
    Complete(ctx context.Context, tx pgx.Tx, req Record) (Receipt, error) // rechecks and records its effect in tx
}

type Engine interface {
    Create(ctx context.Context, r Requester, typ string, raw json.RawMessage, idemKey string) (Record, error)
    Get(ctx context.Context, r Requester, id string) (Record, error) // completes an approved request
    Cancel(ctx context.Context, r Requester, id string) (Record, error)
    Decide(ctx context.Context, u Approver, id string, revision int, d Decision) (Record, error)
}
```

`Requester` and `Approver` are built only from verified credentials. `Complete` runs inside the engine's transaction, so a type's effect and the `completed` state commit together; this proposal has no type with effects outside the database, so there's no outbox. Errors are typed and map to the stable codes: `authorization_pending`, `slow_down`, `access_denied`, `expired`, `conflict`, `invalid_target`, `invalid_details`, `insufficient_scope`, `rate_limited`, `policy_changed`, and 404 for anything the caller can't see.

### Storage

Migration `0004_oidc_approvals.sql`, after [machine-enrollment](machine-enrollment.md)'s `0003`, with the same conventions:

| Table | Holds | Key |
|---|---|---|
| `oidc_approval_requests` | `type`, `requester_sub`, `requester_did`, `requester_machine_id`, `requester_ip`, `resource_id`, `idempotency_key`, `payload` (canonical JSON), `payload_sha256`, `state`, `revision`, `created_at`, `expires_at`, `decided_at`, `decided_by` (Hanko user ID), `decided_ip`, `approved` (the narrowed details), `redeem_by`, `completed_at`, `end_reason`, `receipt` | `id`; unique (`requester_sub`, `idempotency_key`) where the key is set |
| `oidc_approval_grants` | `request_id` (unique), `resource_id`, `principal_sub`, `did`, `machine_id`, `actions`, `created_at`, `expires_at`, `ended_at`, `ended_by` | `id`; indexed on (`resource_id`, `principal_sub`, `did`) for active grants |

There's no decisions table (one decision fits on the request), no assignments table (approvers are resolved live), and no events table or outbox (requesters poll and nothing leaves the database).
The existing 10-minute sweep marks overdue requests `expired` and, after `oidc.approvals.retention` (default `720h`), deletes terminal requests and ended or expired grants. Creating, deciding, completing, cancelling, and ending each log one line with the request, type, requester, resource, approver, and IPs; tokens, cookies, and CSRF tokens are never logged.

### Commands

```sh
hankoid approvals request http://localhost:8080/apps/wiki --action write [--duration 10m] [--reason "…"] [--no-wait]
#   Asked for: write on http://localhost:8080/apps/wiki for 10m
#   Approve at http://localhost:8080/account/approvals/ar_3fq8v2k1m9x0
#   Waiting… (Ctrl-C leaves the request open; hankoid approvals cancel ar_3fq8v2k1m9x0 withdraws it)
#   Approved by bob: write for 5m, until 14:32
hankoid approvals show ar_3fq8v2k1m9x0
hankoid approvals cancel ar_3fq8v2k1m9x0
```

They authenticate with the same token `hankoid cred get` would give for that resource, so the device must already be signed in with `hankoid login`. `request` uses an idempotency key derived from the request's arguments and a random per-invocation nonce, so its own retries never create two requests. It exits 0 when the grant is active, 1 when denied, expired, or cancelled, with the reason, and 2 on usage errors. `show` and `cancel` take the resource from the request, which they remember under `~/.config/hankoid/approvals/` until it ends. With `--machine <alias>`, all three use a machine's credentials from [machine-enrollment](machine-enrollment.md) instead.
A Go client in the same package, `approvals.Client`, has `Create`, `Get`, `Wait` (honours `interval`, `slow_down`, and context cancellation), and `Cancel`.

## Rationale

- **The http-gateway as the first consumer, not machine enrollment.** Moving enrollment approval onto the engine would show nothing new: the demo would look exactly like [machine-enrollment](machine-enrollment.md)'s, and enrollment's requester has no credential yet (it's identified by a key proof and a user code, and its completion creates a principal), so it would bend the engine's requester model on day one. Gating a gateway route adds a capability hankoid doesn't have, uses the engine the way it's meant to be used (an authenticated principal asking for more), and needs no change to a flow that's already drafted. Enrollment can move onto the engine later without changing its public API.
- **A grant, not a token.** Minting a token from a decision would need a token exchange grant, new claims, and a revocation story for tokens resources can't call back about. A grant row checked on each use is revocable immediately, can't be replayed somewhere else, and keeps the rule that an approval is not a credential. Introspection lets resources outside the gateway see grants without a new token type.
- **Approvers from resource config, not from the request or from Hanko assignments.** A requester choosing its approver defeats the point. Per-resource rules reuse the access-rule shape operators already know, and evaluating them live means config and Hanko changes apply to pending requests at once, at the cost of one Hanko check per page view and decision.
- **Self-approval off by default.** Most uses of "ask first" are a second pair of eyes. A single-person setup turns it on explicitly.
- **Asking requires a token for the resource.** It ties every request to a principal that already passed the resource's checks, so the request API can't be used by strangers to put prompts in front of approvers, and the audience check keeps a token for one resource from asking about another.
- **Grants bound to the device.** Binding only to the user would let any of the user's devices use a grant that an approver saw labelled with one device's name.
- **Completion on the requester's poll, not at decision.** It gives one place for the final recheck, starts the grant's clock when the requester is actually there, and makes an abandoned approval expire instead of becoming a grant nobody asked to use.
- **Polling only.** SSE, an events table, and an outbox are what the original sketch had; nothing here needs push, and the same trim was made for machines. Events can be added later without changing request state.
- **Browser decisions only, no signed decisions or challenge endpoint.** Those exist for mobile approvers, which are out of scope. A fresh passkey sign-in plus CSRF is what `/device` already relies on for longer-lived authority.
- **No binding messages or number matching.** The approver sees the requester's identity, device, and IP, and the request is reachable only by its link; number matching helps most when the same person is on both ends, which self-approval-off already rules out by default. It's left for high-risk types later.
- **`/oidc/approvals`, not `/oidc/authorization_requests`.** The latter reads like an RFC 9396 or PAR endpoint, which this isn't. Details are hankoid's own small shape (actions from a configured list) rather than RFC 9396 `authorization_details`, because only trusted config defines what can be asked for.
- **No `hankoid approvals ls`.** A requester's pending requests are short-lived and printed when made; approvers use `/account/approvals`.
- **Only `resource_grant` plus a test type.** `user_authentication` is CIBA, which needs its own grant at the token endpoint, and `admin_operation` needs a design for what the operation is and how the resource proves it ran. Shipping one complete type is better than four half-specified ones.

## Compatibility

Additive and off by default.
New config: `oidc.approvals.*`, `oidc.resources[].approvals`, and `gateway.http_routes[].require_grant`, with the startup checks above. A machine profile may now list the `request_grant` scope.
New routes: `POST /oidc/approvals`, `GET /oidc/approvals/{id}`, `POST /oidc/approvals/{id}/cancel`, `/account/approvals`, `/account/approvals/{id}`, and its decision and grant-ending posts. Discovery gains `hankoid_approvals_endpoint` when enabled.
The gateway's HTTP routes may answer 403 `approval_required` and add `X-Hankoid-Grant` on routes with `require_grant`; routes without it behave exactly as [http-gateway](http-gateway.md) defines. Introspection gains `hankoid_grants` for resources with an `approvals` block. 9P routes don't change.
Removing a device also ends its grants.
Migration `0004` adds two tables to the `hankoid` schema; Hanko's schema doesn't change.
New commands `hankoid approvals request`, `show`, and `cancel`, and a new `oidc/approvals` Go package.

## Security

What's new: a principal that holds a token for a resource with an `approvals` block can put a request in front of that resource's approvers; a signed-in user who passes a resource's `approvers` rule can see those requests and grant, for at most `max_duration`, actions the operator configured; and a requester with a grant can use the gated methods of a gateway route.

- **Approval phishing**, getting someone to approve a request they shouldn't, is the device-code risk again with the same defences: a fresh passkey sign-in, a screen showing who is asking from where and what in configured words, the requester's reason marked as theirs, Deny as default, and a short request lifetime. A grant can't exceed the request, the resource's actions, or `max_duration`.
- **Self-approval** is refused by default, for users and for machine owners, so one compromised account can't approve itself.
- **Requester spoofing:** the requester comes only from the verified token, and creation needs a token for that same resource, so a request can't name someone else or another resource.
- **Prompt spam:** per-requester pending caps and per-requester and per-IP rate limits bound how many requests one principal can raise; a machine needs its owner's `request_grant` approval to raise any.
- **CSRF and stale decisions:** decisions need same-origin, the double-submit token, and the current revision; a competing decision gets 409, and the first one stands.
- **Replay and duplication:** one decision and one completion per request, enforced by row locks and revisions; retries return the recorded outcome; idempotency keys with a different body fail.
- **Privilege drift:** completion rechecks the requester, the resource's config, and the approver; config can only take actions away from pending and approved requests; a grant is looked up on every gated request, so ending it or removing the device takes effect on the next request.
- **Grant transfer:** a grant is bound to the principal and, for devices, the device, and isn't a bearer value, so it can't be copied to another client.
- **Information leaks:** a request is 404 to anyone who isn't its requester or an eligible approver, the same as a missing one. Its ID authorizes nothing.
- **Backend trust:** `X-Hankoid-Grant` is stripped from client requests like every `X-Hankoid-` header, so a backend can rely on it under the same condition as the other identity headers: it accepts connections only from the gateway.
- **No token minting:** no type can issue or extend an access or refresh token, and no endpoint redeems a grant for one.

## Done criteria

- [ ] Demo: approve a write to an HTTP service, in `demo/README.md`. It builds on the [http-gateway](http-gateway.md) demo's `demo/whoami` route, resource `web` at `http://localhost:8080/apps/whoami`: `demo/hankoid.yaml` enables approvals, gives `web` an `approvals` block with action `write` ("Send changes"), approvers `{users: [bob@example.com]}` and `max_duration: 15m`, and gives the route `require_grant: {write: [POST, PUT, PATCH, DELETE]}`. `demo/whoami` also echoes the request method and `X-Hankoid-Grant`.
  - **Setup:** follow the demo README's setup (compose Postgres and Mailpit, `hankoid migrate up`, `hankoid serve all --config demo/hankoid.yaml`), register `alice@example.com` as usual, and register `bob@example.com` (username `bob`) in a private window, which stays open as bob.
  - **Walkthrough:**
    1. As alice: `hankoid login --name demo-http http://localhost:8080/apps/whoami` and approve in alice's browser.
    2. `curl -s -H "$(hankoid cred get http://localhost:8080/apps/whoami)" http://localhost:8080/apps/whoami/` prints `method=GET user=alice`. The same with `-X POST` prints 403 `{"error":"approval_required",…,"action":"write"}`.
    3. `hankoid approvals request http://localhost:8080/apps/whoami --action write --duration 10m --reason "Update the demo page"` prints the approval link and waits.
    4. Restart `hankoid serve all` while it waits. The command keeps polling across the restart.
    5. Open the link in alice's browser: it's read-only, "Waiting for bob@example.com to decide", and alice's `/account/approvals` has nothing to decide.
    6. Open it in bob's window. The page is titled **Approve access** and shows alice, the device demo-http, "Send changes", 10 minutes, and "They say: Update the demo page". Pick 5 minutes and click **Approve**. The terminal prints `Approved by bob: write for 5m, until …` and exits 0.
    7. The POST curl now prints `method=POST user=alice grant=…`, the grant ID shown on bob's `/account/approvals` under active grants.
    8. Bob clicks **End now**. The next POST is 403 `approval_required` again, and the GET still works.
    9. Run step 3 again and have bob click **Deny**: the command prints `Denied by bob` and exits 1. Run it once more with `--no-wait`, then `hankoid approvals cancel <id>`: the link now says the request was cancelled.
- [ ] Scripted: `TestApprovalsDemo` in `demo` runs the walkthrough headless against `HANKOID_TEST_DATABASE_URL` with alice and bob signed in through the admin API: the gated 403, a request, a provider restart while pending, alice's read-only view and her refused decision, bob's narrowed approval through the same form POST the page makes, the POST reaching `demo/whoami` with `X-Hankoid-Grant`, ending the grant, a denial, and a cancel. Runs with `go test ./demo -run TestApprovalsDemo -v`.
- [ ] Config validation: approvals without Postgres, bad durations, an empty `approvers` rule, no actions, a `require_grant` action the resource doesn't define, a method under two actions, and `require_grant` with approvals disabled: `TestApprovalsConfig` in `oidc`.
- [ ] The state machine with `hankoid_test`: create, approve, deny, cancel, expire while pending, expire unredeemed after approval, complete once, and the same outcome on every retry, across two engines on one database and a restart: `TestApprovalLifecycle` in `oidc/approvals`.
- [ ] Concurrent decisions and a decision racing expiry or cancel: exactly one wins, the others get 409 or 410: `TestApprovalRaces` in `oidc/approvals`.
- [ ] Canonical payloads: the stored request never changes, unknown fields are refused, the same idempotency key and body return the same request, and a different body is 409: `TestApprovalIdempotency` in `oidc/approvals`.
- [ ] Requester credentials: device tokens for the resource's audience are accepted, a token for another audience, a removed device, a user failing the route's access rule, and a machine token without `request_grant` or on a resource without `allow_machines` are refused, and the requester comes only from the token: `TestApprovalRequesters` in `oidc`.
- [ ] Approver resolution: only users passing `approvers` see and decide a request, eligibility follows config and Hanko changes while pending, self-approval and an owner approving their machine's request are refused unless `self_approval` is true, and others get 404: `TestApprovalApprovers` in `oidc`.
- [ ] Deciding needs a fresh sign-in, same-origin, the double-submit token, and the current revision; narrowing can remove actions and shorten the duration but not add or lengthen: `TestApprovalDecision` in `oidc`.
- [ ] Completion rechecks: a removed device, a removed action, a removed `approvals` block, and an approver no longer eligible each end the request instead of granting: `TestApprovalCompletionRecheck` in `oidc`.
- [ ] The gateway: gated methods need a grant for the same `sub` and `did`, ungated ones don't, a session request on a gated method is refused, ending a grant or removing the device takes effect on the next request, a database error is 503, and a client-sent `X-Hankoid-Grant` never reaches the backend: `TestHTTPRequireGrant` in `gateway`.
- [ ] Introspection reports `hankoid_grants` for the token's principal only, and only for resources with an `approvals` block: `TestIntrospectGrants` in `oidc`.
- [ ] No approval, of any type, issues or extends a token: `TestApprovalsMintNoTokens` in `oidc`.
- [ ] Limits: `max_pending_per_requester`, the per-IP and per-requester create limits, `slow_down`, and body size: `TestApprovalLimits` in `oidc`.
- [ ] The commands: `request` waits through `slow_down` and a server restart, exits 0, 1, or 2 as described, doesn't create a second request when retried, and `show` and `cancel` find the request: `TestApprovalsCommands` in `cmd/hankoid`.

## Implementation

1. Config and storage: `oidc.approvals`, resource `approvals` blocks, `require_grant`, the startup checks, and migration `0004`.
2. The engine and the `hankoid_test` type in `oidc/approvals`: requests, state transitions, idempotency, expiry, and the sweep.
3. `resource_grant`: validation, approver resolution, narrowing, completion with its rechecks, and grants.
4. The requester API under `/oidc/approvals`, requester authentication for device and machine tokens, limits, and discovery.
5. `/account/approvals` and the confirm screen, reusing `/device`'s templates and CSRF handling.
6. The gateway's `require_grant` check and `X-Hankoid-Grant`, ending grants with their device, and `hankoid_grants` in introspection.
7. `hankoid approvals request`, `show`, and `cancel`, and `approvals.Client`.
8. The demo config, `demo/whoami` changes, the walkthrough in `demo/README.md`, and `TestApprovalsDemo`.

## Open issues

- Should a signed-in browser be able to ask for a grant on a route with `browser: true`? It would need grants bound to a Hanko session instead of a device, and a "Request access" page the gateway links to from its 403.
- Should approvers get a notification at all? The requester delivering the link is enough for the demo and small teams; email through Hanko's mailer is the obvious next step and needs no push.
- `user_authentication` (CIBA) and `admin_operation` are future types. Each needs its own proposal: CIBA, on hold in [ciba](ciba.md), defines a backchannel grant at the token endpoint, and `admin_operation` needs a way to describe one operation and for the resource to prove it ran it once.
- Is `max_pending_per_requester` enough, or does a resource also need a cap on pending requests across requesters?
