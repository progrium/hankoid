---
slug: trusted-devices
title: Trusted devices that sign approval decisions
status: draft
created: 2026-12-01
authors: [progrium]
depends: [approvals]
areas: [oidc, approvals, account, storage, cli]
branch: []
---

# Proposal: Trusted devices that sign approval decisions

## Abstract

Let a person enroll a trusted device, an authenticator, that decides [approvals](approvals.md) requests by signing them. An authenticator is a P-256 key held in the phone's platform keystore (Secure Enclave or StrongBox), enrolled with one issuer after a fresh passkey sign-in in the browser, and limited to the resources its capabilities name. To decide, it fetches the exact immutable request, shows it, gets a single-use challenge for the decision the person chose, and signs a compact JWS (`typ: hankoid-approval+jwt`) over the request's hash, revision, and the narrowed decision. hankoid verifies it and records it through the approvals engine, keeping the signature as evidence. A resource can require that its requests be decided on an authenticator rather than in the browser. Revoking an authenticator stops it at once and ends the grants it approved. This re-adds the challenge endpoint and signed decisions that [approvals](approvals.md) deferred. hankoid's native mobile app for approving and authenticating will be the main authenticator; this proposal ships a reference software authenticator, `hankoid authenticator enroll` and `approve`, with a file key, that speaks the same protocol, so the demo runs without a phone and the app has a working client and test vectors to build against. Push notifications are deferred: the app and the reference client poll while in the foreground.

## Background

[approvals](approvals.md) lets a signed-in device or machine ask for a short-lived grant on a resource, and lets an eligible person decide in the browser at `/account/approvals/{id}`, after a fresh passkey sign-in and with CSRF protection. Its non-goals list mobile apps and signed decisions, and its rationale defers the challenge endpoint to them. This proposal is where they come back.
A browser decision proves that someone held a fresh Hanko session at the moment of the click. It doesn't prove which device they used, it leaves no evidence beyond a log line and the `decided_by` column, and a stolen session cookie inside `max_auth_age` can approve anything its user may approve.
hankoid is getting a native mobile app that people use to approve requests and, later, to authenticate. The app needs a credential of its own for approving that is tied to the phone, survives app restarts without a browser session, and produces a signature over exactly what the person approved. Self-hosted hankoid issuers live on arbitrary domains, and one app build has to work with all of them, and with several at once.
[machine-enrollment](machine-enrollment.md) already defines how hankoid accepts public JWKs, computes RFC 7638 thumbprints, verifies short-lived JWTs signed by a client key, and records `jti`s against replay in `oidc_jwt_replays`. Authenticators reuse those rules; they aren't machines, because a machine is a principal that gets tokens and an authenticator never gets one.

Goals:

- A person can approve from a phone, and the decision is signed by a key that never leaves it.
- The signature covers the exact request and the exact decision, never merely "this phone is online".
- Enrolling needs a fresh passkey sign-in in the browser, so a stolen session or an app login alone can't add one.
- Trust is per issuer: one app holds a separate key for each issuer and never merges them.
- An operator can require signed decisions for a sensitive resource.
- Losing a phone never locks anyone out, and revoking it takes effect at once.
- The demo runs without a phone, with a reference authenticator that the app can be checked against.

Non-goals: push notifications and the endpoints to register for them, CIBA and approving user sign-in, signing in to hankoid with the app, platform key attestation, multi-party quorum, and the mobile app itself. See Open issues.

## Proposal

### Concepts

| Concept | What it is |
|---|---|
| Authenticator | `au_<random>`: one enrolled P-256 public key, bound to one Hanko user on one issuer, with a label, capabilities, and a revocation time. |
| Capability | What an authenticator may sign. This proposal defines one kind, `approve:<resource id>` or `approve:*`, below. |
| Enrollment | A pending association of a key with a user, confirmed in the browser with a user code. |
| Proof | A compact JWT, `typ: hankoid-authenticator+jwt`, that authenticates one API call by the key. |
| Challenge | `ac_<random>`: a single-use nonce bound to one authenticator, one request revision, and one exact decision, with a 60-second lifetime. |
| Signed decision | A compact JWS, `typ: hankoid-approval+jwt`, over a challenge's claims. Stored with the decision it produced. |

### Capabilities

A capability limits what an authenticator can do; it never adds eligibility. Deciding a request on an authenticator needs all of:

1. The authenticator is active and its capabilities cover the request: `approve:*` covers every resource, and `approve:<id>` covers the resource with that ID in `oidc.resources`.
2. Its user passes the resource's `approvers` rule, evaluated live as [approvals](approvals.md) defines, with the same self-approval rule.

So `approve:*` on bob's phone lets it decide exactly what bob may decide in the browser, and `approve:web` lets it decide only requests on `web`.
Capabilities are fixed at enrollment, chosen by the person on the confirm screen from what the authenticator asked for. They can't be widened later; widening means enrolling again. Rename and revoke are the only changes. A capability naming a resource that's later removed from config matches nothing.
A resource opts in to requiring authenticators with `approvals.require_authenticator: true`. Its requests can then only be decided by a signed decision; the browser confirm screen shows them read-only with "Decide this on a trusted device". This is the risk knob: an operator marks the resources where a stolen session must not be enough.
No other capability kinds exist yet. Future ones, such as signing in or approving administrative operations, need their own proposals.

### Configuration

```yaml
oidc:
  approvals:
    enabled: true
  authenticators:                   # new; requires approvals.enabled
    enabled: true
    enroll_ttl: 10m                 # how long an enrollment can wait for the browser confirmation
    challenge_ttl: 60s              # how long a decision challenge stays usable
    max_per_user: 5                 # active authenticators per user
    poll_interval: 3s               # minimum interval for enrollment and pending-list polling
  resources:
    - id: web
      approvals:
        approvers: {users: [bob@example.com]}
        actions: {write: Send changes}
        require_authenticator: false  # new; true refuses browser decisions on this resource
```

- Startup checks: `authenticators.enabled` needs `approvals.enabled`; durations are positive, `challenge_ttl` is at most 5 minutes, `enroll_ttl` at most 1 hour; `max_per_user` is between 1 and 20; `require_authenticator: true` needs `authenticators.enabled`.
- The algorithm isn't configurable: ES256 only, because it's the one curve both Secure Enclave and StrongBox hold. The proof rules reuse machine-enrollment's `assertion_max_age` and `clock_skew` values.
- Without `oidc.authenticators`, nothing changes, and approvals behave exactly as [approvals](approvals.md) defines.

### Keys and proofs

An authenticator key is `{"kty":"EC","crv":"P-256","x":…,"y":…}` with `alg` `ES256`, and nothing else: private members, other curves, `x5c`, `jku` and remote key references are refused, as in [machine-enrollment](machine-enrollment.md). The server computes the RFC 7638 thumbprint itself, and the JWS `kid` is that thumbprint. A thumbprint is unique across authenticators and machines, and never reused, even after revocation.
Every authenticator API call except the signed decision carries a proof in the `Authenticator-Proof` header: a compact JWT with header `{"typ":"hankoid-authenticator+jwt","alg":"ES256","kid":<thumbprint>}` and claims `iss` (the authenticator ID, or the thumbprint before enrollment completes), `aud` (the exact public URL called), `htm` (the HTTP method), `iat`, `exp` and a random `jti` of at least 128 bits. Lifetime, skew, and replay rules are machine-enrollment's, with purpose `authenticator` in `oidc_jwt_replays`, so a replayed proof fails on every replica and after a restart.
A proof from a revoked authenticator is 401 `authenticator_revoked`; any other failure is 401 `invalid_proof`. No call ever accepts a bearer token or a Hanko session in place of a proof; [account-management](account-management.md) adds bearer tokens for read-only calls only.
ES256 JWS signatures are the 64-byte `r||s` form; platform keystores return DER, and the reference client and test vectors show the conversion.

### Enrollment

Enrollment follows the shape of [device-sign-in](device-sign-in.md): the device shows a code and a link, the person confirms in a browser where they can sign in with their passkey, and the device polls.

1. The authenticator generates a fresh key for this issuer, nonexportable and, on a phone, protected by an OS user-verification policy. It calls `POST /oidc/authenticators/enrollments` with `{"jwk": …, "label": "bob's phone", "capabilities": ["approve:*"]}` and a proof whose `iss` is the thumbprint. The label is at most 64 characters of plain text.
2. hankoid answers 201 with `id`, `user_code` (8 characters from device-sign-in's alphabet), `verification_uri_complete` (`{public_url}/account/authenticators/enroll?user_code=…`), `expires_in`, and `interval`. The authenticator shows the link, the code, and the key's fingerprint (the first and last 4 bytes of the thumbprint, in hex).
3. The person opens the link. `/account/authenticators/enroll` needs a sign-in from the last `oidc.device.max_auth_age`, or it redirects to `/signin?fresh=1` and comes back. It shows the label, the fingerprint, the requested capabilities in words ("Approve requests on any resource you can approve", or the resource names), where the enrollment came from next to the person's own IP, and a warning that this device will be able to approve on their behalf. The person can narrow capabilities to fewer resources, and confirms or cancels. Cancel is the default button. The form is same-origin with the double-submit token, like `/device`.
4. Confirming checks `max_per_user`, then inserts the authenticator and marks the enrollment confirmed in one transaction.
5. The authenticator polls `GET /oidc/authenticators/enrollments/{id}` with a proof. Pending is 400 `authorization_pending`, polling too fast is 429 `slow_down` with the interval growing 3 seconds, a cancelled one is 400 `access_denied`, an expired one 400 `expired_token`. Confirmed answers `authenticator_id`, `user` (Hanko user ID and username), `capabilities`, and `issuer`. Every later poll by the same key returns the same authenticator; one enrollment never creates two.

A key with an open enrollment can't start another. An enrollment's user code is stored hashed and can be confirmed once.
Recovery needs nothing special. Enrolling only needs a fresh passkey sign-in, so a person who loses every authenticator signs in with another passkey, or recovers their Hanko account the way Hanko already allows, and enrolls a new one. Browser decisions keep working throughout for resources without `require_authenticator`.

### Deciding

```mermaid
sequenceDiagram
    participant A as Authenticator
    participant H as hankoid
    A->>H: GET /oidc/authenticators/approvals (proof)
    H-->>A: pending requests: exact bytes, hash, revision, labels
    Note over A: show request, person picks approve or deny, narrows
    A->>H: POST .../approvals/{id}/challenge (proof, decision)
    H-->>A: claims to sign, with nonce
    Note over A: check claims against what was shown, user verification, sign
    A->>H: POST .../approvals/{id}/decision (signed decision)
    H-->>A: decided request
```

**Listing.** `GET /oidc/authenticators/approvals` lists pending requests the authenticator may decide, by the two rules under Capabilities, newest first, at most 50. Each entry has `id`, `revision`, `expires_in`, `request` (the request's stored canonical JSON from [approvals](approvals.md), base64url-encoded, exactly as stored), `request_hash` (base64url SHA-256 of those bytes), and `display`: the resource name, the requester (user and device name and client, or machine name and owner), the action labels, the requester's IP, and whether the requester is the authenticator's own user. `GET /oidc/authenticators/approvals/{id}` returns one entry, including requests that are no longer pending, so a client that lost a response can see what happened. Requests it may not see are 404.
The authenticator decodes `request` strictly (no duplicate keys, no unknown fields, at most 8 KB), computes its hash itself, and shows the parsed fields next to the labels, with the reason under "They say" as [approvals](approvals.md) does.

**Challenge.** `POST /oidc/authenticators/approvals/{id}/challenge`, with a proof, takes the decision the person chose:

```json
{"revision": 1, "result": "approve", "actions": ["write"], "duration_seconds": 300}
```

hankoid checks eligibility, the revision, and narrowing exactly as a browser decision would (a deny takes no actions or duration), and refuses a request with a different revision (409 `conflict`), no longer pending (409 `conflict`), or expired (410). It answers `challenge_id`, `expires_in`, and `claims`, the exact payload to sign:

```json
{
  "iss": "au_7kq2m4x8v1c0",
  "sub": "<Hanko user ID>",
  "aud": "http://localhost:8080/oidc/authenticators/approvals/ar_3fq8v2k1m9x0/decision",
  "iat": 1796032800,
  "exp": 1796032860,
  "nonce": "<single-use, 128 bits>",
  "request_id": "ar_3fq8v2k1m9x0",
  "request_revision": 1,
  "request_hash": "<base64url SHA-256 of the request bytes>",
  "decision": {"result": "approve", "actions": ["write"], "duration_seconds": 300}
}
```

An authenticator has at most one open challenge per request; a new one replaces the old. Changing the decision means a new challenge.

**Checks before signing.** The authenticator signs only if every claim is one it can account for: `iss` and `sub` are its own, `aud` is the decision URL for this request on the issuer it enrolled with, `request_id`, `request_revision`, and `request_hash` match the request it computed and displayed, `decision` equals what the person chose, `exp - iat` is at most `challenge_ttl` (5 minutes at most), and there are no other claims. Then it asks the OS for user verification and signs with header `{"typ":"hankoid-approval+jwt","alg":"ES256","kid":<thumbprint>}`. It never signs text it hasn't checked this way.

**Decision.** `POST /oidc/authenticators/approvals/{id}/decision` takes the compact JWS as the body (`Content-Type: application/jose`, at most 4 KB) and no proof header: the signed decision is its own proof. hankoid refuses an `alg` other than ES256, a `typ` other than `hankoid-approval+jwt`, any `crit`, `jwk`, `jku` or `x5c` header, duplicate JSON keys, and an expired JWS. In one transaction that locks the request and the authenticator rows, it checks that the `kid` belongs to an active authenticator, the signature verifies, `iss`, `sub`, and `aud` match it and the URL, the challenge with that `nonce` exists, is unconsumed, unexpired, and belongs to this authenticator and request, and every claim equals what the challenge recorded. It rechecks eligibility live, consumes the challenge, and calls the approvals engine's `Decide` with the authenticator as the approver's provenance. The answer is the request's state, as from `GET /oidc/authenticators/approvals/{id}`.
Any failure in the signature, `kid`, nonce, or claims is 400 `invalid_proof`; a consumed challenge is 409 `challenge_used`; a request that changed is 409 `conflict`; an ineligible approver is 404. A lost answer is recovered by reading the request, never by signing again with the same nonce.

### Changes to approvals

- `Approver` gains an optional `Authenticator` (ID and the signed decision), and `Decide` records it. `oidc_approval_requests` gains `decided_via` (`browser` or `authenticator`), `decided_authenticator_id`, and `decision_jws`, the exact compact JWS, kept as long as the request is.
- A browser decision on a resource with `require_authenticator: true` is 403, and its confirm screen is read-only.
- `/account/approvals` and the requester's read-only page say "on bob's phone" next to a decision made on an authenticator. `hankoid approvals request` prints `Approved by bob on bob's phone: …`.
- Requesters, the requester API, completion, grants, and the gateway are unchanged.

### Account pages

`/account/authenticators`, linked from `/account` next to devices, is a server-rendered page listing the user's authenticators: label, fingerprint, capabilities, enrolled and last-used times, and **Rename** and **Revoke** forms, same-origin with the double-submit token.
Renaming changes only the label. Revoking needs only a signed-in session, not a fresh one, so a person who has just lost a phone can act at once; it can only take authority away.

### Revocation and lost devices

Revoking an authenticator, in one transaction that locks its row:

1. Sets `revoked_at` and `revoked_by`. Every later proof or signed decision from it fails with `authenticator_revoked`.
2. Deletes its open challenges.
3. Ends every active grant that came from a decision it signed, with `ended_by` naming the revocation.

That's the one policy, with no option: a lost phone's approvals can't be told apart from an attacker's, grants last at most `max_duration` (24 hours at most), and a requester whose grant ends can simply ask again. Decisions already recorded stay recorded, with their signatures, so the audit trail is intact.
Revoking an authenticator doesn't touch the phone's other credentials. If the app also signed in as a device with [device-sign-in](device-sign-in.md), the revoke page links to `/account/devices` to remove that too. Removing a Hanko user revokes all their authenticators the same way.
Decision verification and revocation both lock the authenticator row, so a decision either commits before the revocation, and its grant is then ended, or fails.

### Reference authenticator

A Go package, `authenticator`, implements the client side, usable without the CLI:

```go
type Credentials struct {
    Issuer, AuthenticatorID, UserID string
    Capabilities                    []string
    Signer                          crypto.Signer // *ecdsa.PrivateKey on P-256, or a hardware-backed signer
}

func Discover(ctx context.Context, issuer string) (*Client, error) // rejects an issuer mismatch or an insecure endpoint
func (c *Client) Enroll(ctx context.Context, label string, caps []string, key crypto.Signer) (*Enrollment, error)
func (c *Client) WaitEnrolled(ctx context.Context, e *Enrollment, key crypto.Signer) (*Credentials, error)
func (c *Client) Pending(ctx context.Context, cr *Credentials) ([]Request, error) // decodes strictly, verifies hashes
func (c *Client) Challenge(ctx context.Context, cr *Credentials, r Request, d Decision) (*Challenge, error)
func CheckClaims(cr *Credentials, r Request, d Decision, ch *Challenge) error  // the checks before signing
func (c *Client) Decide(ctx context.Context, cr *Credentials, ch *Challenge) (*Request, error) // signs after CheckClaims
```

`authenticator/testdata/vectors.json` holds fixed keys, requests, challenges, and signed decisions, both valid and each kind of invalid, so the mobile app's implementation can be tested against the same cases.
The commands store each authenticator under `~/.config/hankoid/authenticators/<alias>/`: `key.pem` (mode 0600, a software key standing in for the phone's keystore) and `authenticator.json` (issuer, ID, user, capabilities, thumbprint). They never touch the device credentials file or machine keys.

```sh
hankoid authenticator enroll --issuer http://localhost:8080/oidc --label "bob's phone" [--alias phone] [--capability approve:web]
#   Open http://localhost:8080/account/authenticators/enroll?user_code=BCDF-GHJK
#   Code: BCDF-GHJK   Key fingerprint: 3f2a1b7c…9c1e04d2
#   Enrolled as bob's authenticator "bob's phone" (approve:*)

hankoid authenticator approve [--alias phone] [ar_id] [--wait] \
  [--deny] [--action write] [--duration 5m] [--yes] [--save-decision FILE] [--key-file FILE]
#   ar_3fq8v2k1m9x0  web: Send changes, 10m, from alice on demo-http (127.0.0.1)
#     They say: Update the demo page
#   Approve? [y/N/d(eny)] y   Duration [10m]: 5m
#   Approved: write for 5m

hankoid authenticator list
```

- `enroll` generates a fresh P-256 key per enrollment and resumes polling with the saved key if interrupted. `--capability` may repeat and defaults to `approve:*`.
- `approve` lists pending requests and prompts for each; with an ID it shows only that one; with `--wait` it polls until one arrives. `--yes` with `--action`, `--duration`, or `--deny` decides without prompting, for scripts. It always shows the request before signing, runs `CheckClaims`, and exits 0 when a decision is recorded, 1 when it's refused (revoked, conflict, expired, not eligible) with the reason, and 2 on usage errors.
- `--save-decision` writes the signed JWS to a file after it's sent, and `--key-file` signs with a different key: both exist for testing and the demo's tampering step, and print a warning.
- `list` shows the local authenticators, their issuers, and whether the issuer still accepts each.

### Endpoints

All take and return JSON unless noted, over HTTPS or loopback HTTP, with `Cache-Control: no-store`, and are rate-limited per key and per IP. Discovery adds `hankoid_authenticators_endpoint` (`{issuer}/authenticators`) when enabled.

| Method and path | Who | Does |
|---|---|---|
| `POST /oidc/authenticators/enrollments` | new key, proof | Start an enrollment |
| `GET /oidc/authenticators/enrollments/{id}` | the same key, proof | Poll it |
| `GET /oidc/authenticators/approvals` | authenticator, proof | Pending requests it may decide |
| `GET /oidc/authenticators/approvals/{id}` | authenticator, proof | One request, in any state |
| `POST /oidc/authenticators/approvals/{id}/challenge` | authenticator, proof | Get the claims to sign for a decision |
| `POST /oidc/authenticators/approvals/{id}/decision` | authenticator, signed decision | Record the decision |
| `GET /account/authenticators` | Hanko session | Page: your authenticators |
| `GET`, `POST /account/authenticators/enroll` | fresh Hanko session, same-origin, CSRF | Confirm or cancel an enrollment |
| `POST /account/authenticators/{id}/rename` | Hanko session, same-origin, CSRF | Rename |
| `POST /account/authenticators/{id}/revoke` | Hanko session, same-origin, CSRF | Revoke |

There are no notification endpoints; see Open issues.

### Storage

Migration `0005_oidc_authenticators.sql`, after [approvals](approvals.md)'s `0004`, with the same conventions:

| Table | Holds | Key |
|---|---|---|
| `oidc_authenticators` | `user_id`, `label`, `jwk`, `jwk_thumbprint` (unique), `capabilities`, `created_at`, `created_ip`, `last_used_at`, `revoked_at`, `revoked_by` | `id` |
| `oidc_authenticator_enrollments` | `jwk_thumbprint`, `jwk`, `label`, `requested`, `user_code_hash` (unique), `state` (`pending`, `confirmed`, `cancelled`), `user_id`, `capabilities`, `authenticator_id`, `requester_ip`, `interval_s`, `last_polled_at`, `expires_at` | `id`, with one open enrollment per thumbprint |
| `oidc_authenticator_challenges` | `authenticator_id`, `request_id`, `request_revision`, `nonce_hash` (unique), `claims`, `expires_at`, `consumed_at` | `id`; unique open challenge per (`authenticator_id`, `request_id`) |

It also adds `decided_via`, `decided_authenticator_id`, and `decision_jws` to `oidc_approval_requests`, and a check that a thumbprint isn't in both `oidc_authenticators` and `oidc_machines`.
Authenticator rows are never deleted, so a revoked key can't come back. The existing 10-minute sweep deletes enrollments an hour after they expire and challenges once expired or consumed. Enrolling, confirming, cancelling, renaming, revoking, and each signed decision log one line with the authenticator, user, request, and IPs; proofs, signed decisions, and user codes are never logged.

## Rationale

- **Custom keys, not passkeys.** hankoid is a passkey system, and a passkey with the request hash as the WebAuthn challenge would give a nonexportable key, a signature over the request, and real user-verification flags. It doesn't fit the app. A native app can only use a passkey for a relying party it's associated with through `apple-app-site-association` or `assetlinks.json` on that domain, and one app build can't be associated with every self-hosted hankoid's domain. A shared relay domain would put a third party in every issuer's trust. And passkeys are usually synced across a person's devices by their platform, so a passkey doesn't identify "this phone", and revoking it from one place doesn't revoke the copies. A key generated in the Secure Enclave or StrongBox, enrolled per issuer, identifies one device on one issuer, and works the same against any domain. Passkeys stay what they are today: how a person signs in, including the fresh sign-in that confirms an enrollment.
- **Not machines.** Machine identities already have keys and proofs, but a machine is a principal: it's issued tokens and gets grants. An authenticator acts only for its user and is never issued a token, so it has its own table and capability model, and reuses only the key and proof rules.
- **Hash the stored bytes, not RFC 8785.** The device needs to know that what it signs is what it showed. Sending the request's exact stored bytes and hashing them on both sides gives that without either side canonicalizing, so the app needs no JSON canonicalization library and there's no canonicalization bug to disagree about. The decision is small and travels in clear inside the signed claims, so it needs no separate hash.
- **A challenge per decision.** A server nonce bound to one revision and one exact decision makes a signature usable once, for one outcome, and stops a device's clock from mattering for replay. Signing without a challenge would need jti tracking and trust in the device's clock for freshness.
- **Proofs on every call, no bearer session.** The app's approval authority comes from its key alone. A stolen session token or app login can't list or decide requests, and the reference client needs no browser session at all.
- **Enrollment confirmed in the browser with a fresh passkey sign-in.** It ties a new authenticator to the person's strongest existing credential, works for any issuer, and is the same ceremony people already know from `/device`. Letting an existing authenticator enroll another would make one stolen phone a way to add more; it's left out.
- **Capabilities only narrow.** Eligibility stays in resource config, evaluated live, so there's one source of truth for who may approve. Capabilities only bound what a lost key could do.
- **Revoking ends grants, always.** An optional or deferred policy leaves the most important question to the moment someone has just lost a phone. Grants are short, and asking again is cheap.
- **`require_authenticator` per resource.** Most resources are fine with browser decisions; a few shouldn't be decidable with a stolen cookie. A per-resource flag is the smallest knob that says that.
- **No assurance claims.** The server can't see whether the phone used a biometric or whether the key is in hardware, and the reference client uses a file key. hankoid records how a decision was made, not how strongly the person was verified. Platform attestation is in Open issues.
- **Polling, no notification endpoints.** Push isn't designed yet, and endpoints with nothing behind them would fix a shape too early. The app polls while it's open, which is what the demo needs.
- **A reference client in Go.** The demo and `TestTrustedDevicesDemo` need an authenticator, and the app needs a client that's known to be correct. One implementation serves both, with test vectors to keep the app honest.

## Compatibility

Additive and off by default.
New config: `oidc.authenticators.*` and `oidc.resources[].approvals.require_authenticator`, with the startup checks above.
New routes: the `/oidc/authenticators/…` endpoints and the `/account/authenticators` pages. Discovery gains `hankoid_authenticators_endpoint` when enabled. `/account` links to the new page.
Approvals: a resource with `require_authenticator: true` refuses browser decisions with 403. Decisions record how they were made, and the approvals pages and `hankoid approvals request` say so. Nothing else in [approvals](approvals.md) changes.
Migration `0005` adds three tables and three columns to `oidc_approval_requests` in the `hankoid` schema; Hanko's schema doesn't change.
New commands `hankoid authenticator enroll`, `approve`, and `list`, local state under `~/.config/hankoid/authenticators/`, and a new `authenticator` Go package.

## Security

What's new: a key confirmed by a fresh passkey sign-in can list and decide the approval requests its user may decide, within its capabilities, without a browser session. A resource can require that.

- **Silent enrollment:** a stolen session or app login can't enroll; confirming needs a sign-in from the last `max_auth_age`, same-origin, and CSRF, and an existing authenticator can't add another.
- **Enrollment phishing**, getting someone to confirm an attacker's key, is the device-code risk again with the same defences: the page warns what confirming grants, shows the label, fingerprint and the requester's IP, defaults to Cancel, and the enrollment expires in `enroll_ttl`. The authenticator then shows on `/account/authenticators`, where it can be revoked. Capabilities can be narrowed on the confirm screen.
- **Signing something other than what was shown:** the device hashes the exact request bytes it parsed and displayed, and refuses claims it can't account for, so a tampered list or challenge produces a refusal, not a signature.
- **Replay and redirection:** a signed decision names its endpoint in `aud`, its request, revision and hash, its decision, and a single-use nonce consumed in the same transaction as the decision; replaying it, or using it for another request, revision, decision, or issuer, fails.
- **Key substitution:** only ES256 on P-256 is accepted, the `kid` must be an active authenticator's thumbprint, and embedded or remote keys in headers are refused.
- **Lost or stolen phone:** revoking needs only a session, takes effect on the next call on every replica, and ends the grants it approved. Capabilities bound what it could do before that.
- **Stolen browser session:** can't decide requests on resources with `require_authenticator`, can't enroll without a fresh sign-in, and can revoke but not add authenticators.
- **Overclaiming:** hankoid doesn't claim biometric or hardware assurance it can't verify. Operators who need it wait for attestation, in Open issues.
- **Evidence:** every signed decision is stored as the exact JWS, so who approved what, and on which key, can be checked later without trusting hankoid's logs.
- **Lockout:** losing every authenticator leaves browser decisions and enrollment, both with a passkey sign-in, so nobody is locked out by a lost phone alone.

## Done criteria

- [ ] Demo: approve from a trusted device, in `demo/README.md`. It builds on the [approvals](approvals.md) demo, with `demo/hankoid.yaml` enabling `oidc.authenticators`, and two terminals: terminal 1 is alice's, and terminal 2 plays bob's phone.
  1. **Enroll:** in terminal 2, bob runs `hankoid authenticator enroll --issuer http://localhost:8080/oidc --label "bob's phone"`, which creates a key and prints a link, a code, and a fingerprint. He opens the link in his browser window, signs in again with his passkey, sees the same code and fingerprint, and confirms. The command prints `Enrolled as bob's authenticator "bob's phone" (approve:*)`, and `bob's phone` shows on `http://localhost:8080/account/authenticators`.
  2. **Request:** in terminal 1, alice's `curl -X POST` to `demo/whoami` gets 403 `approval_required`, and she runs `hankoid approvals request http://localhost:8080/apps/whoami --action write --duration 10m --reason "Update the demo page"`.
  3. **Approve on the "phone":** in terminal 2, `hankoid authenticator approve --save-decision /tmp/decision.jws` lists the pending request with its exact details: the resource, "Send changes", 10 minutes, alice on demo-http, and "They say: Update the demo page". Bob answers `y`, narrows it to 5 minutes, and it signs. Terminal 1 prints `Approved by bob on bob's phone: write for 5m, until …`, and alice's POST now prints `method=POST user=alice grant=…`.
  4. **Tampering fails:** `curl -X POST -H 'Content-Type: application/jose' --data-binary @/tmp/decision.jws http://localhost:8080/oidc/authenticators/approvals/<id>/decision` is 409 `challenge_used`. Alice makes a second request, and `hankoid authenticator approve --key-file /tmp/other.pem` with a freshly generated P-256 key is 400 `invalid_proof` and exits 1.
  5. **Lost phone:** bob clicks **Revoke** next to `bob's phone` on `/account/authenticators`. Alice's next POST is 403 `approval_required` again, because the grant it signed has ended. `hankoid authenticator approve` in terminal 2 prints `authenticator revoked` and exits 1, and bob can still approve alice's second request from the browser at its approval link.
- [ ] Scripted: `TestTrustedDevicesDemo` in `demo` runs the same five steps headless against `HANKOID_TEST_DATABASE_URL`, with alice and bob signed in through the admin API and the authenticator driven through the `authenticator` package and the same form POSTs the pages make: enrollment and confirmation, the gated 403 and a request, the listed request's details, a narrowed signed approval and the POST reaching `demo/whoami`, the replayed decision and the wrong key refused, and revocation ending the grant, refusing the authenticator, and leaving browser approval working. Runs with `go test ./demo -run TestTrustedDevicesDemo -v`.
- [ ] Config validation: authenticators without approvals, bad durations, `challenge_ttl` over 5 minutes, `max_per_user` out of range, and `require_authenticator` with authenticators disabled: `TestAuthenticatorsConfig` in `oidc`.
- [ ] Enrollment: a fresh sign-in is required, a stale one redirects, same-origin and CSRF are enforced, capabilities can be narrowed but not widened, `max_per_user` is enforced, cancel and expiry are reported to the poller, repeated polls return the same authenticator, a key with an open enrollment can't start another, and a machine's key is refused: `TestAuthenticatorEnrollment` in `oidc`.
- [ ] Proofs: wrong `aud`, wrong `htm`, expired, future-dated, replayed across two providers on one database, other algorithms and curves, private or remote key members, and a revoked authenticator are each refused: `TestAuthenticatorProofs` in `oidc`.
- [ ] Listing and capabilities: an authenticator sees only requests its user may decide and its capabilities cover, eligibility follows config and Hanko changes, self-approval follows the resource's rule, and others are 404: `TestAuthenticatorListing` in `oidc`.
- [ ] Signed decisions: the wrong user, issuer, audience, key, request, revision, hash, decision, or nonce, an expired JWS, a consumed challenge, a replaced challenge, extra or duplicate claims, and `crit` or embedded-key headers are each refused, and a valid one is recorded with its JWS: `TestAuthenticatorDecisions` in `oidc`.
- [ ] Races: concurrent signed and browser decisions, and a signed decision racing revocation, leave exactly one outcome, and a decision that commits before a revocation has its grant ended: `TestAuthenticatorRaces` in `oidc`.
- [ ] `require_authenticator`: browser decisions are refused and the confirm page is read-only, signed decisions work, and resources without it accept both: `TestRequireAuthenticator` in `oidc`.
- [ ] Revocation: it refuses later proofs and decisions, deletes open challenges, ends the grants it signed and no others, keeps recorded decisions, and removing a Hanko user revokes their authenticators: `TestAuthenticatorRevocation` in `oidc`.
- [ ] Client checks: `CheckClaims` refuses every tampered field in the test vectors, and the strict request decoder refuses duplicate keys, unknown fields, and oversize bodies: `TestCheckClaims` in `authenticator`.
- [ ] Test vectors: every vector in `authenticator/testdata/vectors.json` verifies or fails on the server exactly as labelled: `TestAuthenticatorVectors` in `oidc`.
- [ ] The commands: `enroll` resumes after interruption, `approve` prompts, decides with `--yes`, waits with `--wait`, and exits 0, 1, or 2 as described, and `list` reports a revoked authenticator: `TestAuthenticatorCommands` in `cmd/hankoid`.

## Implementation

1. Config, startup checks, and migration `0005`.
2. Key and proof verification, reusing machine-enrollment's JWK, thumbprint, and replay code.
3. Enrollment: the endpoints, `/account/authenticators/enroll`, and the confirm screen.
4. Listing, challenges, and signed-decision verification, and the approvals engine's `Approver` provenance and new columns.
5. `require_authenticator`, and the approvals pages and `hankoid approvals request` showing how a decision was made.
6. `/account/authenticators` with rename and revoke, revocation ending grants, and revocation on user removal.
7. The `authenticator` package, its test vectors, and `hankoid authenticator enroll`, `approve`, and `list`.
8. The demo config, the walkthrough in `demo/README.md`, and `TestTrustedDevicesDemo`.

## Open issues

- Push notifications: how the app learns of a request while closed (APNs and FCM through a relay hankoid trusts, or a per-issuer subscription), and the endpoints to register for them. On hold in [approval-push](approval-push.md); while the app is open, [account-management](account-management.md) adds long polling to the pending list.
- Platform attestation (App Attest, Android Key Attestation): should an issuer be able to require proof that a key is hardware-backed and user-verification-gated, and record that assurance?
- Signing in with the app: using an authenticator for login or CIBA needs a new capability kind and its own proposal.
- Should a resource be able to require a decision on an authenticator other than one belonging to the requesting user's own account, for setups where `self_approval` is on?
- Should the browser confirm screen offer a WebAuthn assertion over the request hash, so browser decisions also leave a signature?
