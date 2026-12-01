---
slug: account-management
title: Account activity, grant management, and live approval lists
status: draft
created: 2026-12-01
authors: [progrium]
depends: [approvals, trusted-devices, native-clients]
areas: [account, approvals, authenticators, storage, cli]
branch: []
---

# Proposal: Account activity, grant management, and live approval lists

## Abstract

Give people, in the browser and on a trusted device, three things they can't do today: see and end the grants that concern them, read a log of what happened to their account's devices, machines, authenticators, approvals, and grants, and see new approval requests the moment they're made. Grants and activity get JSON APIs under `/account/api/` for the browser and under `/oidc/authenticators/` for authenticators that hold a new `manage` capability, plus an `/account/activity` page. Every new list uses one pagination convention: `{"items": [...], "next_cursor": "..."}`, newest first, with opaque cursors. An authenticator's pending-approvals list gains long polling, `?wait=25&watch=<token>`, which holds the request until the list changes, so an open app shows a new request within a second without push notifications. Read-only authenticator calls (the pending list, one request, grants, and activity) also accept an ordinary OIDC access token for a built-in `hankoid-authenticators` resource, so an app can poll without signing a proof, and without a Face ID prompt, on every call. The authenticator's key stays for decisions and every other change. Lost devices are already handled by [trusted-devices](trusted-devices.md) and aren't changed here.

## Background

[approvals](approvals.md) creates grants and lets the people involved end them from `/account/approvals`, a server-rendered page. There's no JSON for grants, and no way to see a grant's history once it has ended.
[trusted-devices](trusted-devices.md) lets an authenticator list and decide requests, with proofs on every call. Its list is a plain poll at `poll_interval`, 3 seconds by default, which is both slow to show a new request and wasteful when nothing changes: every poll is a signed proof and a live eligibility check against Hanko. It has one capability kind, `approve:`, and says new kinds need their own proposal.
What has happened to an account is scattered: [device-sign-in](device-sign-in.md) and [machine-revocation](machine-revocation.md) record approval and revocation times on their rows, approvals log one line per transition, and trusted-devices keeps signed decisions on the request. None of it is visible to the person whose account it is, and the log lines are only for the operator.
Push notifications were the original answer to "show me new requests". They need an APNs or FCM credential that belongs to whoever publishes the app, which a self-hosted hankoid doesn't have, so they're deferred to [approval-push](approval-push.md). Long polling gives an open app the same immediacy with nothing but HTTP to the issuer.

Goals:

- A person can list the grants that concern them and end the ones they may end, from the browser or a trusted device.
- A person can read what happened to their account, with who did it, from where, and through what.
- An open approver app sees a new request within about a second of its creation, on any number of replicas, without push.
- All new list APIs page the same way.

Non-goals: push notifications, server-sent events, an admin-wide activity view, exports, managing devices, machines, or authenticators from an authenticator, recovery flows beyond what [trusted-devices](trusted-devices.md) defines, and changing the shapes of existing JSON APIs. See Open issues.

## Proposal

### Pagination

Every list this proposal adds, and every list a later proposal adds, follows these rules:

- `GET` with `limit` (1 to 100, default 50) and `cursor`, plus the list's own filters. An unknown query parameter, or a bad value, is 400 `invalid_request`.
- The answer is `{"items": [...], "next_cursor": "..."}`, with `next_cursor` absent on the last page.
- Items are ordered newest first by creation time and then ID, so pages are stable while new items arrive at the front.
- A cursor is opaque base64url. It holds the position (time and ID of the last item) and a digest of the filters it was made with. It isn't signed and isn't a secret: every page is filtered by what the caller may see at that moment, so a forged cursor can only skip ahead. A cursor used with different filters, or that doesn't decode, is 400 `invalid_cursor`; clients start again from the first page.
- An object the caller may not see is 404, the same as one that doesn't exist, both in lists and by ID.
- Errors are `{"error": "...", "error_description": "..."}`, as elsewhere in the provider.

Existing lists, `/account/api/devices` and `/account/api/machines`, keep their shapes; see Open issues.

### The `manage` capability

[trusted-devices](trusted-devices.md) capabilities gain a second kind, `manage`, which lets an authenticator use the grant and activity APIs below for its own user. It doesn't let it decide anything, and it never adds eligibility: what it can see and end is exactly what its user could in the browser.
An authenticator asks for `manage` at enrollment like any capability, and the confirm screen at `/account/authenticators/enroll` shows it as "See your account's activity and grants, and end grants". The person can untick it. Existing authenticators don't gain it; as trusted-devices says, widening means enrolling again.
A call that needs `manage` from an authenticator without it is 403 `insufficient_capability`.

### Grants

A grant, as these APIs show it:

```json
{
  "id": "gr_5m2k8q0v1x3c",
  "state": "active",
  "resource": {"id": "web", "name": "web", "audience": "http://localhost:8080/apps/whoami"},
  "principal": {"type": "device", "user": {"id": "…", "name": "alice"}, "device": {"id": "…", "name": "demo-http"}},
  "actions": [{"id": "write", "label": "Send changes"}],
  "details": null,
  "request_id": "ar_3fq8v2k1m9x0",
  "decided_by": {"id": "…", "name": "bob", "via": "authenticator", "authenticator": "bob's phone"},
  "created_at": "2026-12-01T14:22:00Z",
  "expires_at": "2026-12-01T14:27:00Z",
  "ended_at": null,
  "ended_by": null,
  "can_end": true
}
```

- `state` is `active`, `expired`, or `ended`, computed from the row with the database's time. `principal.type` is `device` or `machine`; a machine shows its name and its owner. `details` is the grant's approved path entries when [resource-grants](resource-grants.md) is implemented, and null otherwise. `ended_by` says who or what ended it: a user, an authenticator, a device removal, or a machine revocation.
- A grant is **visible** to the requesting user (for a machine, its owner), to the user who approved it, and to anyone who currently passes the resource's `approvers` rule, evaluated live, as [approvals](approvals.md) does. `can_end` is true for the requesting user and current eligible approvers, which is approvals' rule for **End now**, and only while the grant is active.

| Method and path | Who | Does |
|---|---|---|
| `GET /account/api/grants` | Hanko session, same-origin | Grants you can see; filters `state` (`active` default, `ended`, `all`) and `resource` (ID) |
| `GET /account/api/grants/{id}` | Hanko session, same-origin | One grant |
| `DELETE /account/api/grants/{id}` | Hanko session, same-origin, CSRF | End it, if `can_end` |
| `GET /oidc/authenticators/grants` | authenticator with `manage`, proof or bearer | The same list, for its user |
| `GET /oidc/authenticators/grants/{id}` | authenticator with `manage`, proof or bearer | One grant |
| `POST /oidc/authenticators/grants/{id}/end` | authenticator with `manage`, proof | End it, if `can_end` |

Ending is the same operation as **End now** on `/account/approvals`, in one transaction that locks the grant: it sets `ended_at` and `ended_by` and takes effect on the gateway's next request, as approvals defines. Ending an ended or expired grant answers the grant as it is, 200, so a retry after a lost answer succeeds. Ending only takes authority away, so it needs a signed-in session, not a fresh one, as revoking a device does.
The session APIs follow the same-origin rule `/account/api/devices` uses; `DELETE` also needs the double-submit token the account pages use.

### Activity

hankoid records an activity event in the same transaction as each of these changes, so an event exists exactly when its change committed:

| Type | When |
|---|---|
| `device.approved`, `device.removed` | A device is approved at `/device`, or removed by its user, an admin, or the sweep |
| `machine.enrolled`, `machine.revoked` | A machine enrollment is approved, or the machine is revoked by any path in [machine-revocation](machine-revocation.md) |
| `authenticator.enrolled`, `authenticator.renamed`, `authenticator.revoked` | The [trusted-devices](trusted-devices.md) account page actions, and revocation when a Hanko user is removed |
| `approval.requested`, `approval.approved`, `approval.denied`, `approval.cancelled`, `approval.expired` | The [approvals](approvals.md) transitions, including expiry when it's noticed on read or by the sweep |
| `grant.started`, `grant.ended` | A request completes into a grant, or a grant is ended by anyone or anything |

An event:

```json
{
  "id": "ev_01JE8Y6X1T6D3B6Q",
  "at": "2026-12-01T14:22:00Z",
  "type": "approval.approved",
  "actor": {"kind": "user", "id": "…", "name": "bob"},
  "via": "authenticator",
  "via_name": "bob's phone",
  "target": {"kind": "approval", "id": "ar_3fq8v2k1m9x0", "name": "Send changes on web for 5m"},
  "related": {"grant": null, "device": "…", "machine": null, "authenticator": "au_7kq2m4x8v1c0"},
  "ip": "127.0.0.1"
}
```

- `actor.kind` is `user`, `device`, `machine`, or `system` (the sweep, the reconcile loop, or an admin action, with `name` saying which). `via` is `browser`, `authenticator`, `cli`, or `system`.
- `target.name` is rendered from trusted config and stored rows when the event is written, never from a requester's free text, so a reason can't put words into someone's activity log. The requester's reason stays on the request.
- `ip` is the client IP the frontend's trusted-proxy rules compute, and is shown only to the users the event is about.
- Events carry no tokens, proofs, signed decisions, user codes, or cookies.

An event is **visible** to the users it's about, which are recorded on the event when it's written: the actor if it's a user, the user who owns the target (the device's user, the machine's owner, the authenticator's user, a request's requesting user or owner), and, for approval and grant events, the user who decided. Being an eligible approver who didn't decide isn't enough; those people see pending requests in their approvals list, not other people's history.

| Method and path | Who | Does |
|---|---|---|
| `GET /account/api/activity` | Hanko session, same-origin | Events about you; filters `type` (repeatable, exact or a prefix such as `grant.`), `since`, `until` (RFC 3339) |
| `GET /oidc/authenticators/activity` | authenticator with `manage`, proof or bearer | The same, for its user |
| `GET /account/activity` | Hanko session | Page: the last 30 days, 50 at a time, with a type filter and **Older** link |

`/account/activity` is server-rendered with plain links, like `/account/devices`, and linked from `/account` beside devices and authenticators.
Events are never edited. The 10-minute sweep deletes them after `oidc.activity.retention`.

### Bearer reads for authenticators

[trusted-devices](trusted-devices.md) requires a proof on every authenticator call. On a phone the key is gated by biometrics, so each proof is a Face ID prompt, and a list that refreshes every few seconds or every long poll can't work that way. Reads therefore also accept a bearer access token; everything that changes state still needs the key.

- When `oidc.authenticators.enabled` is true, hankoid registers a built-in resource with ID `hankoid-authenticators` and audience `{issuer}/authenticators`. A client may list it in `resources` like any configured resource, and its tokens carry that audience. It has no secret and can't be introspected; only hankoid itself accepts it. Configuring a resource with that ID or audience is a startup error.
- These calls take either a proof or `Authorization: Bearer <token>` together with an `Authenticator: au_…` header naming the authenticator: `GET /oidc/authenticators/approvals` (with or without `wait`), `GET /oidc/authenticators/approvals/{id}`, `GET /oidc/authenticators/grants`, `GET /oidc/authenticators/grants/{id}`, and `GET /oidc/authenticators/activity`.
- A bearer call is accepted when `Provider.Authenticate` accepts the token for the `hankoid-authenticators` audience (signature, expiry, client, and the device it carries still active), the named authenticator is active, and its user is the token's `sub`. The answer is exactly what a proof from that authenticator would get, capabilities included. A token for any other audience, a mismatched user, or a missing `Authenticator` header is 401 `invalid_token`; a revoked authenticator is 401 `authenticator_revoked`.
- Every other authenticator call keeps requiring a proof, and a bearer token there is 401 `invalid_proof`: enrollment and its polling, challenges, signed decisions (which are their own proof), and ending a grant.
- Where the token comes from is up to the client. The [approver-app](approver-app.md) uses refresh tokens from the code flow, which [native-clients](native-clients.md) allows a native client to be configured for. Its sign-in then shows on `/account/devices` like any device, and removing it there ends the app's reads without touching its authenticator.

### Live pending lists

`GET /oidc/authenticators/approvals`, the list from [trusted-devices](trusted-devices.md), takes two optional parameters:

- `wait`: seconds to hold the request open, 1 to 30.
- `watch`: the token from the previous answer.

With `wait`, the answer is `{"items": [...], "watch": "<token>", "interval": 3}`, where `items` is the list exactly as trusted-devices defines it. Without `wait`, the answer is unchanged.
The server answers at once if there's no `watch`, if `watch` doesn't decode, or if the list it would return differs from the one `watch` describes. Otherwise it holds the request until the list changes or `wait` runs out, then answers with the current list either way. A `watch` token is opaque: a digest of the IDs and revisions in the list, so a new request, a decision made elsewhere, an expiry, or a change in eligibility all count as changes.
How a change is noticed:

- Every approvals transition (create, decide, cancel, complete, expire) runs `NOTIFY hankoid_approvals` in its transaction. Each instance holds one `LISTEN` connection and wakes its waiters on a notification, so a request created on one replica wakes waiters on every replica once it commits.
- A woken waiter recomputes its list, eligibility included, and answers only if the digest differs. It also recomputes every 10 seconds without a notification, which catches changes in Hanko or config that send no notification, and a lost `LISTEN` connection.
- The proof or bearer token is checked once, when the request arrives, as for any call. A revocation of the authenticator, or removal of the token's device, while waiting is noticed at the next recompute: the waiter answers 401 `authenticator_revoked` or `invalid_token`.

Limits:

- One open wait per authenticator. A new one answers the older one at once with its current list, so a client that lost track of a request can't pile them up.
- Each instance holds at most `oidc.approvals.max_waiters` waits, 1,000 by default. Past that, a request with `wait` is answered at once, and the client is expected to wait `interval` before asking again.
- A client loops: send, get an answer, send again with the new `watch`. It waits `interval` before asking again only after an error or an answer that came back early with an unchanged list. Thirty seconds keeps each wait under the 60-second idle timeouts common in reverse proxies.
- The handler clears the server's write deadline for these requests only, through `http.ResponseController`, and every other route keeps today's timeouts.

The browser keeps the page at `/account/approvals` as approvals defines it; it doesn't use long polling. See Open issues.

### Reference authenticator

The `hankoid authenticator` commands from [trusted-devices](trusted-devices.md) gain:

```sh
hankoid authenticator approve --wait [--alias phone]   # now long-polls instead of polling every interval
hankoid authenticator grants [--alias phone] [--all] [--resource web]
#   gr_5m2k8q0v1x3c  active   web: Send changes, alice on demo-http, until 14:27 (approved by you on bob's phone)
hankoid authenticator end-grant [--alias phone] gr_5m2k8q0v1x3c
#   Ended gr_5m2k8q0v1x3c
hankoid authenticator activity [--alias phone] [--type grant.] [--limit 20] [--cursor C] [--json]
#   14:22  approval.approved  bob on bob's phone: Send changes on web for 5m   127.0.0.1
```

`activity` prints the next page's cursor at the end when there is one. `enroll` takes `--capability manage`. The Go package gains `Client.Grants`, `Client.EndGrant`, `Client.Activity`, and `Client.WaitPending`, which loops as described above and honours context cancellation.

### Configuration

```yaml
oidc:
  approvals:
    max_waiters: 1000         # new; open long-poll waits per instance
  activity:
    retention: 2160h          # new; 90 days
```

Activity is recorded whenever `oidc.store` is `postgres`, since it's written in the same transactions as the changes it records. `retention` is between `24h` and `9600h` (400 days). `max_waiters` is at least 1.

### Storage

A new migration, numbered after [trusted-devices](trusted-devices.md)' `0005` when this is built:

| Table | Holds | Key |
|---|---|---|
| `oidc_activity` | `at`, `type`, `actor_kind`, `actor_id`, `actor_name`, `via`, `via_name`, `target_kind`, `target_id`, `target_name`, `related` (JSON), `ip`, `user_ids` (the users it's about, a `uuid[]` with a GIN index) | `id`, sortable by time; indexed on (`at`, `id`) |

Grants need no new storage. The pagination cursors and `watch` tokens aren't stored.

## Rationale

- **Long polling, not push or server-sent events.** Push needs a publisher's APNs credential, which a self-hosted hankoid doesn't have; [approval-push](approval-push.md) records that question. SSE needs a stream that outlives proofs, a resume protocol, and buffering in every proxy in between. A long poll is one ordinary request per change or per 30 seconds, authenticated like every other call, works through any proxy, and degrades to plain polling if anything goes wrong.
- **A `watch` digest, not an event cursor.** The question the app asks is "is my list different", and the list depends on live eligibility, which no event stream knows about. A digest of the list answers that directly, has nothing to resume, and can't skip anything.
- **`LISTEN`/`NOTIFY` plus a 10-second recompute.** Notifications make a new request show up on other replicas at once. They're lost when a connection drops and don't cover Hanko or config changes, so a slow recompute catches the rest. Neither needs a new table.
- **Long polling for authenticators only.** The browser page is server-rendered with plain forms and a strict CSP, and someone at a desk refreshes. The phone is where a person waits for a request.
- **A `manage` capability, not reusing `approve:*`.** Reading a person's whole activity log is different authority from approving on one resource, and trusted-devices made capabilities fixed at enrollment so a person sees what a device can do. A separate capability keeps an `approve:web` device from reading everything.
- **No device, machine, or authenticator management from an authenticator.** Those are already managed in the browser, revoking an authenticator is deliberately browser-only in [trusted-devices](trusted-devices.md), and a phone that can remove the person's other devices is a bigger target. Grants are short-lived and ending one only takes authority away.
- **Activity written in the same transaction.** An audit trail that can miss a change, or record one that rolled back, isn't one. An outbox would only be needed to send events somewhere else, which nothing here does.
- **Visibility by who an event is about.** Approvers resolve live and can change, so "everyone who could have approved" is neither stable nor small. The people named in the event are.
- **Unsigned cursors.** Each page is filtered by authorization at read time, so a cursor can't reveal anything. Signing would need a key and a rotation story for no protection.
- **Bearer tokens for reads, the key for changes.** A biometric-gated key can't sign a proof every 30 seconds without a Face ID prompt each time. A second, unprotected key per authenticator would work, but adds a key type, enrollment fields, and test vectors to trusted-devices for something an access token already does. Reads reveal what the browser would show the same user and change nothing, so a token is enough for them. Decisions, ending grants, and enrollment keep the key, so a stolen token can't approve, deny, or end anything.
- **No token issuance events.** Machines and devices ask for tokens every few minutes; logging each would bury everything else. The last-used times on devices and machines already show activity.

## Compatibility

Additive. New routes: `/account/api/grants`, `/account/api/grants/{id}`, `/account/api/activity`, `/account/activity`, `/oidc/authenticators/grants`, `/oidc/authenticators/grants/{id}`, `/oidc/authenticators/grants/{id}/end`, and `/oidc/authenticators/activity`.
`GET /oidc/authenticators/approvals` gains `wait` and `watch`; without `wait` it answers exactly as [trusted-devices](trusted-devices.md) defines. The read-only authenticator routes accept a bearer token with an `Authenticator` header as well as a proof. A built-in `hankoid-authenticators` resource exists when authenticators are enabled.
A new capability `manage`. New config `oidc.approvals.max_waiters` and `oidc.activity.retention`.
One migration adds `oidc_activity`; approvals, device, machine, and authenticator transitions also write to it.
`hankoid authenticator` gains `grants`, `end-grant`, and `activity`, and `approve --wait` long-polls.

## Security

What's new: a signed-in user, or an authenticator with `manage`, can list grants they're involved in or could approve, end the ones approvals already let them end, and read events about themselves; and an authenticator can hold a request open for up to 30 seconds.

- **Information leaks:** grants and events are filtered per object by live authorization, unknown and invisible objects are both 404, and events show IPs only to the users they're about. Free text from requesters never enters an event.
- **Capability creep:** `manage` is asked for and shown at enrollment, can be unticked, and can't be added later; without it an authenticator can't read activity or grants.
- **Stolen read tokens:** a bearer token for `hankoid-authenticators` lets its holder read the pending list, grants, and activity its authenticator could, until the token expires or its device is removed at `/account/devices`. It can't decide, end a grant, or enroll, and a token can only name an authenticator of its own user.
- **Ending grants** needs only a session or a proof because it only removes authority, and follows approvals' rule for who may.
- **CSRF:** the session `DELETE` is same-origin with the double-submit token; the `GET`s change nothing.
- **Resource exhaustion:** one wait per authenticator, a per-instance cap, a 30-second maximum, recomputes only on notification or every 10 seconds, and the existing per-key and per-IP rate limits on authenticator calls.
- **Stale authority while waiting:** eligibility and revocation are rechecked on every recompute, and an answer is always the list as it is at that moment.
- **Audit integrity:** events are written in the same transaction as their change and never edited; retention is bounded and configured.

## Done criteria

- [ ] Demo: see a request instantly and manage the grant, in `demo/README.md`. It builds on the [trusted-devices](trusted-devices.md) demo, with bob's reference authenticator in terminal 2.
  1. Bob enrolls with `hankoid authenticator enroll --issuer http://localhost:8080/oidc --label "bob's phone" --capability 'approve:*' --capability manage`, and the confirm page lists "See your account's activity and grants, and end grants".
  2. Bob runs `hankoid authenticator approve --wait`. In terminal 1, alice runs `hankoid approvals request http://localhost:8080/apps/whoami --action write --duration 10m --reason "Update the demo page"`. The request appears in bob's terminal in under a second, with `poll_interval` set to 30s in `demo/hankoid.yaml` for this step so it's clear the long poll, not the interval, delivered it. Bob approves 5 minutes, and alice's POST goes through.
  3. `hankoid authenticator grants` lists the grant with "approved by you on bob's phone". `hankoid authenticator activity` lists `grant.started`, `approval.approved`, and `approval.requested`, newest first.
  4. In alice's browser, `/account/activity` shows her request, bob's approval on bob's phone, and the grant starting, and nothing about bob's authenticator. `curl` of `/account/api/grants` with alice's session shows the grant with `can_end: true`.
  5. `hankoid authenticator end-grant <id>`: alice's next POST is 403 `approval_required`, and both activity views show `grant.ended` by bob via authenticator.
  6. `hankoid authenticator activity --limit 2` prints two events and a cursor, and `--cursor` with it prints the next two.
  7. An authenticator enrolled with only `approve:*` gets 403 `insufficient_capability` from `grants`.
- [ ] Scripted: `TestAccountManagementDemo` in `demo` runs the walkthrough headless against `HANKOID_TEST_DATABASE_URL`, with alice and bob signed in through the admin API, the request created on a second provider instance on the same database while bob's long poll waits on the first, and the answer arriving within one second. Runs with `go test ./demo -run TestAccountManagementDemo -v`.
- [ ] Pagination: limits, ordering with ties on time, stable pages while new items arrive, a cursor reused with other filters, a garbage cursor, unknown parameters, and a forged cursor revealing nothing invisible: `TestAccountPagination` in `frontend`.
- [ ] Grant visibility and ending: requester, machine owner, decider, current eligible approvers, a removed approver, and an unrelated user; `can_end`; idempotent ending; CSRF on the session `DELETE`; and `manage` required on the authenticator routes: `TestAccountGrants` in `oidc`.
- [ ] Activity: every listed transition writes exactly one event in its transaction and a rolled-back one writes none, visibility by the users recorded, no free text or secrets in events, type prefixes and time filters, and retention by the sweep: `TestAccountActivity` in `oidc`.
- [ ] Long polling: an immediate answer without `watch` or with a changed list, a held request answered on a change from another instance, a timeout with an unchanged list, eligibility changes noticed by the recompute, a lost `LISTEN` connection, a newer wait answering the older, `max_waiters`, and revocation while waiting: `TestAuthenticatorLongPoll` in `oidc`.
- [ ] Bearer reads: a token for `hankoid-authenticators` with the right `Authenticator` header reads the pending list (with and without `wait`), a request, grants, and activity exactly as a proof would; a token for another audience, another user's authenticator, a missing header, a removed device, and a revoked authenticator are refused; and challenges, decisions, ending grants, and enrollment refuse bearer tokens: `TestAuthenticatorBearerReads` in `oidc`.
- [ ] Write deadlines are cleared only for long-poll requests: `TestLongPollDeadlines` in `frontend`.
- [ ] Commands: `approve --wait` long-polls and recovers from errors at `interval`, `grants`, `end-grant`, and `activity` with paging: `TestAuthenticatorManageCommands` in `cmd/hankoid`.

## Implementation

1. The pagination helper and its errors.
2. `oidc_activity`, event writing in each transition's transaction, visibility, and the retention sweep.
3. The grant view, visibility, and ending, shared by `/account/approvals` and the new APIs.
4. The session APIs and `/account/activity`.
5. The `manage` capability at enrollment, the authenticator routes for grants and activity, the built-in `hankoid-authenticators` resource, and bearer reads.
6. `NOTIFY` in approvals transitions, the `LISTEN` loop, waiters, `wait` and `watch`, and the write-deadline change.
7. The reference authenticator's commands and client methods.
8. The demo config, walkthrough, and `TestAccountManagementDemo`.

## Open issues

- Should `/account/api/devices` and `/account/api/machines` move to the pagination envelope, with a versioned path or a breaking change while they're still drafts?
- An admin activity view across users under `/admin/hankoid/`, with the admin API's existing gate: which events, and should IPs be shown there?
- Should the browser's `/account/approvals` page refresh itself, through long polling or a meta refresh, when it's left open?
- Should requesters' `GET /oidc/approvals/{id}` take `wait` too, so `hankoid approvals request` returns the moment a decision is made?
