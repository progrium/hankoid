---
slug: ciba
title: Backchannel sign-in for confidential clients (CIBA)
status: hold
created: 2026-12-01
authors: [progrium]
depends: [approvals, trusted-devices]
areas: [oidc, approvals]
branch: []
---

# Proposal: Backchannel sign-in for confidential clients (CIBA)

## Abstract

A placeholder for OpenID Connect Client-Initiated Backchannel Authentication in poll mode: a registered confidential client asks hankoid to sign a named user in, the user approves on a trusted device or in the browser, and the client gets ordinary user tokens from the token endpoint. It's on hold because nothing in hankoid needs it yet, and it depends on the `user_authentication` approval type that [approvals](approvals.md) deferred.

## Background

CIBA is for a confidential client that wants tokens for a user who isn't at that client: a support console, a kiosk, a call-center tool. The CLI case, a device without a good browser, is already covered by the device flow in [device-sign-in](device-sign-in.md), and machines use `client_credentials` from [machine-enrollment](machine-enrollment.md) and never get user tokens.
[approvals](approvals.md) ships only `resource_grant`, and names `user_authentication` as a future type that needs its own grant at the token endpoint. [trusted-devices](trusted-devices.md) lists CIBA as a non-goal.

## Proposal

None yet. A proposal taken off hold would define:

- A `user_authentication` approval type, whose approver is the user being signed in and whose completion lets the token endpoint issue user tokens, which no approval type does today.
- `POST /oidc/backchannel_authentication`, for configured confidential clients only, with `login_hint` resolved server-side without revealing whether an account exists, an optional `binding_message`, and per-client and per-user prompt limits.
- The `urn:openid:params:grant-type:ciba` grant at `/oidc/token` in poll mode, with CIBA's errors and interval rules, consumed once.
- Discovery fields, advertised only once implemented, and conformance testing before it's enabled anywhere real.

## Rationale

- **On hold, not declined.** It's the standard answer for its use case, and the approvals engine and trusted devices make it a modest addition. It waits for a client that needs it, because it's the one flow where hankoid would put an unsolicited sign-in prompt in front of a user.

## Compatibility

None while on hold.

## Security

None while on hold. A design must stop clients from prompting arbitrary users, and must never issue user tokens from a `resource_grant`.

## Done criteria

- [ ] Written when this proposal comes off hold.

## Implementation

1. Find a confidential client that needs it, then write the proposal.

## Updates

- 2026-12-01: On hold. It needs a confidential client that wants user tokens, which nothing in hankoid has yet, and the `user_authentication` approval type that [approvals](approvals.md) deferred.
