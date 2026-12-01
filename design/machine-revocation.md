---
slug: machine-revocation
title: Machine identities, resource enforcement and revocation
status: draft
created: 2026-12-01
authors: [progrium]
depends: [machine-enrollment]
areas: [oidc, machine, gateway, admin, cli]
branch: []
---

# Proposal: Machine identities, resource enforcement and revocation

## Abstract

Teach protected resources to accept the machine tokens from [machine-enrollment](machine-enrollment.md), and let owners, admins, and machines themselves revoke machines. `Provider.Authenticate` and introspection learn a typed machine principal, the gateway and userinfo keep refusing machines, and revocation is enforced by refusing new tokens at once and reporting old ones inactive at introspection, with the 5-minute token lifetime as the bound for resources that only verify locally. A reconcile loop revokes machines whose owner was deleted or no longer passes the profile's access rule, so token issuance never waits on Hanko. There's no machine revocations feed, live-session revalidation, or grace period in this phase.

## Background

After [machine-enrollment](machine-enrollment.md), a machine can get access tokens, but nothing in hankoid accepts them: `Provider.Authenticate` refuses any `client_id` that isn't a configured client, so introspection says `active: false` and the gateway refuses them. Only a resource that verifies tokens itself can use them, and nothing can revoke a machine short of editing config.
Device sign-in has the pieces this reuses: introspection for resources, `/account/devices` and its JSON API, the admin JSON API with `X-Admin-UI: 1`, and the 10-minute sweep (see [spec/oidc.md](../spec/oidc.md) and [device-sign-in](device-sign-in.md)). It also has a revocations feed and an in-process `OnRevoke` hook, which the gateway uses to close live connections; this proposal doesn't extend them to machines.

## Proposal

### Machine principals at resources

`Principal` gains `Type` (`user` or `machine`) and `MachineID`. `Provider.Authenticate(ctx, raw, audience)` keeps its checks (signature, issuer, `typ: at+jwt`, `exp`, and the audience) and, for a token whose `client_id` starts with `machine:`, requires instead of a configured client:

- `sub == client_id`, and `principal_type: machine`;
- the machine exists and isn't revoked (one indexed read);
- the resource for `audience` has `allow_machines: true`;
- every scope in the token is still in the machine's effective permissions for that resource, so narrowing a profile also stops tokens already issued.

A token that fails any of these is `ErrInvalidToken`; a database error is returned as an error, so callers fail closed. User and device tokens are checked exactly as today. A user token with a `machine:` `sub`, or a machine token without one, is refused.
**Introspection** (`POST /oidc/introspect`) answers for an active machine token `active`, `sub`, `client_id`, `principal_type: machine`, `scope`, `aud`, `exp` and `iss`, and no `username` or `did`. Anything `Authenticate` refuses is `active: false`.
**Userinfo** refuses machine tokens explicitly, not only by audience. **The gateway** refuses a machine principal with 401 on every route, and startup rejects a gateway route whose resource has `allow_machines: true`, until a proposal defines how a machine maps to a 9P identity.
**The resource contract** for machines, documented in the spec:

- Verify the JWT locally as for any token, check `principal_type`, and authorize each operation by scope; holding a token doesn't authorize anything its scopes don't name.
- Introspect when a connection or session starts. A resource that only verifies locally accepts a revoked machine's token until it expires, at most `access_token_ttl` (5 minutes by default).
- Don't keep a connection open past its token's `exp` without introspecting again or making the machine reconnect with a new token.

`/oidc/revocations` stays devices only.

### Revoking

Revoking sets `revoked_at` and `revoked_by`, in a transaction that takes the machine row `FOR UPDATE`, so a token request racing it either finishes first or sees the revocation ([machine-enrollment](machine-enrollment.md) reads the row `FOR SHARE`). It's permanent: there's no reactivation, and the row stays so its ID and key can't be reused. Each revocation logs one line with the machine, owner, who revoked it, and why.

| Route | Who | Does |
|---|---|---|
| `GET /account/machines` | Hanko session | Page listing your machines, with Rename and Remove |
| `GET /account/api/machines` | Hanko session, same-origin | Your machines |
| `PATCH /account/api/machines/{id}` | owner, same-origin | Rename (64 characters at most) |
| `DELETE /account/api/machines/{id}` | owner, same-origin | Revoke, `revoked_by = owner` |
| `GET /admin/hankoid/machines?user_id=…` | admin, `X-Admin-UI: 1` | Anyone's machines, filtered by owner |
| `DELETE /admin/hankoid/machines/{id}` | admin, `X-Admin-UI: 1` | Revoke, `revoked_by = admin` |
| `POST /oidc/machines/self/revoke` | the machine | Revoke itself, `revoked_by = self` |

- Each list entry has the ID, name, owner (admin only), profile, key fingerprint, approved and effective permissions, created and last-issued times, and status. Last issued isn't presence; a resource that cares about presence tracks it itself.
- A machine that isn't yours is 404, not 403. Revoking an already revoked machine you may revoke is 200.
- `/account/machines` is a server-rendered page with plain forms, like `/account/devices`, and needs the same CSRF protection.

**Self-revoke** takes `client_id`, `client_assertion_type` and a client assertion whose `aud` is the self-revoke URL. For an active machine the assertion is verified, as at the token endpoint, and the machine is revoked. For a machine that's already revoked, or a `client_id` that doesn't exist, the answer is 200 with nothing done, so a retry after a lost answer succeeds without anyone having to authenticate as a revoked machine; the assertion is never accepted anywhere else. An active machine with a bad assertion gets 401 `invalid_client`.

### Reconciling owners

Every `oidc.machines.reconcile_interval` (default `10m`), one instance, chosen with a transaction-scoped advisory lock, walks the active machines by owner:

- An owner Hanko says doesn't exist: revoke their machines, `revoked_by = owner_deleted`.
- An owner who fails the machine's profile `access` rule: revoke that machine, `revoked_by = access`, as a device refresh does today.
- A Hanko error, or a timeout: log it, change nothing, and try again next round. The loop never revokes because Hanko couldn't answer.

A machine whose profile was removed from config isn't revoked: its effective permissions are empty, so it can't get tokens, and putting the profile back restores it. A deleted owner's machine keeps working for at most one interval plus one token lifetime.

### Commands

```sh
hankoid machine status build1    # issuer, client ID, fingerprint, and the server's view: active or revoked, effective permissions
hankoid machine unlink build1    # self-revoke, then delete the local key once the server answers 200
hankoid machine forget build1    # delete the local key only, with a warning that the machine is still active
```

`status` reads the server's view from `POST /oidc/machines/self` (below). `unlink` keeps the key if the server can't be reached, and says so.
`POST /oidc/machines/self`, with a client assertion whose `aud` is that URL, returns the machine's own entry (as in the account list, without the owner), so a machine can see what it may ask for; a revoked machine gets 401 `invalid_client`.

### Demo resource

`examples/whoami` gains `--introspect`: with it, each request is introspected with the resource's secret as well as verified locally, and an inactive token is 401. The answer also says which check it used.

## Rationale

- **No machine revocations feed, live revalidation, or grace period yet.** Tokens last 5 minutes, revocation stops new ones at once, and introspection reports old ones inactive at once. That covers resources that introspect per connection, and bounds the rest. A feed (`?kind=machine` on `/oidc/revocations`) can be added when a resource with long-lived machine connections needs closing faster than that.
- **Revoke on ineligibility, not suspend.** The original sketch let a machine resume if its owner regained access. Revoking matches what device refresh already does (`revoked_by = access`), needs no suspended state, and re-enrolling is one command. If temporary suspensions turn out to be common, a `suspended_at` column can come later.
- **A reconcile loop, not a check per token.** Hanko being down shouldn't stop every machine. The loop moves the dependency off the request path and only acts on definite answers.
- **Self-revoke of a revoked machine just succeeds.** Authenticating with a revoked key, even for one operation, is a special case in the verifier that would have to be reasoned about forever. Answering 200 needs none, and revealing that a machine ID is revoked leaks nothing useful.
- **The gateway refuses machines.** The gateway sends a 9P `uname` derived from a user; a machine has none, and guessing one would let machines act as users on shared backends.
- **`Authenticate` rechecks permissions.** One row read per check keeps narrowing a profile from waiting out tokens already issued, which matters more than shaving a query.

## Compatibility

Additive. `Principal` gains `Type` and `MachineID`; existing callers see `Type: user` for every token they accept today. Introspection answers for machine tokens on resources with `allow_machines`, and adds `principal_type` to user tokens too (`user`).
New config: `oidc.machines.reconcile_interval`. New routes: `/account/machines`, `/account/api/machines` and `/account/api/machines/{id}`, `/admin/hankoid/machines` and `/admin/hankoid/machines/{id}`, `POST /oidc/machines/self` and `POST /oidc/machines/self/revoke`. New `revoked_by` values `owner`, `admin`, `self`, `access`, `owner_deleted`. No migration: the columns are in `0003`.
A gateway route on a resource with `allow_machines: true` becomes a startup error.
New commands `hankoid machine status`, `unlink`, and `forget`.

## Security

What's new: a resource can accept machine tokens, owners and admins can revoke machines, and a machine can read its own entry and revoke itself.

- **Revoked machines** can't get tokens from the moment the revocation commits, and their tokens are inactive at introspection then too. A resource that never introspects is exposed for up to one token lifetime, which the spec states.
- **A deleted or ineligible owner** loses their machines within one reconcile interval; until then the machines keep only their approved, profile-limited permissions.
- **Users and machines don't mix:** userinfo and the gateway refuse machines, `Authenticate` checks the `sub` namespace both ways, and introspection names the principal type.
- **Enumeration:** another user's machine is 404. Self-revoke answers 200 for unknown and revoked IDs, which only says an ID isn't active.
- **CSRF** on the account routes, and `X-Admin-UI` on the admin ones, as for devices.

## Done criteria

- [ ] Demo: after the [machine-enrollment](machine-enrollment.md) demo, with `examples/whoami --introspect`, remove the machine at `http://localhost:8080/account/machines`. Then `hankoid machine token demo …` fails with `invalid_client`, `curl -u whoami:… -d token=$OLD http://localhost:8080/oidc/introspect` answers `{"active": false}`, and the curl to `whoami` with the old token answers 401. Without `--introspect`, the old token keeps working until its `exp` and then fails.
- [ ] The same demo, headless: `TestMachineRevocationDemo` in `e2e` enrolls, gets a token, revokes through `/account/api/machines` with the test approver's session, and checks the token request, introspection, and `whoami` all refuse. Runs with `go test ./e2e -run TestMachineRevocationDemo -v`.
- [ ] `Authenticate` and introspection accept an active machine's token only on an opted-in resource and within effective permissions, and refuse it once revoked, narrowed, or with a mixed-up `sub`: `TestMachineAuthenticate` and `TestMachineIntrospect` in `oidc`.
- [ ] Userinfo refuses machine tokens: `TestMachineUserinfo` in `oidc`.
- [ ] The gateway refuses machine principals, and startup refuses a gateway route on an `allow_machines` resource: `TestGatewayRefusesMachines` in `gateway`.
- [ ] Owners list, rename and revoke their own machines and get 404 for others'; admins list and revoke anyone's; CSRF and `X-Admin-UI` are required: `TestAccountMachines` and `TestAdminMachines` in `oidc`.
- [ ] Self-revoke revokes with a valid assertion, answers 200 for revoked and unknown IDs, and 401 for an active machine with a bad assertion: `TestMachineSelfRevoke` in `oidc`.
- [ ] A token request racing a revocation never returns a token after the revocation commits: `TestMachineRevokeRace` in `oidc`.
- [ ] The reconcile loop revokes for a deleted owner and a failed access rule, leaves machines of a removed profile alone, runs on one instance at a time, and changes nothing while Hanko errors: `TestMachineReconcile` in `oidc`.
- [ ] `status` shows the server's view, `unlink` deletes the key only after a 200, and `forget` warns: `TestStatusUnlinkForget` in `machine`.

## Implementation

1. `Principal.Type` and `MachineID`, machine checks in `Authenticate`, introspection, userinfo, and the gateway refusal and startup check.
2. Revocation in the store, with the row lock, and self-revoke and `/oidc/machines/self`.
3. The account page and API, and the admin API.
4. The reconcile loop.
5. `hankoid machine status`, `unlink` and `forget`, `whoami --introspect`, `TestMachineRevocationDemo`, and the spec.

## Open issues

- Is 10 minutes the right reconcile default, and should a Hanko user-deleted webhook, if Hanko offers one, trigger a pass at once?
- Should the generated admin UI get a machines panel in this phase, or is the JSON API enough, as it was for devices?
