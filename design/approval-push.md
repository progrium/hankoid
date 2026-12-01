---
slug: approval-push
title: Push notifications for approval requests
status: hold
created: 2026-12-01
authors: [progrium]
depends: [account-management, approver-app]
areas: [approvals, authenticators, ios]
branch: []
---

# Proposal: Push notifications for approval requests

## Abstract

A placeholder for waking an approver's phone when a request arrives while the app is closed. It's on hold so self-hosted hankoid keeps working with nothing but its own HTTP endpoints: an open app already sees new requests within a second through [account-management](account-management.md)'s long polling, and [approver-app](approver-app.md) pops them up in the foreground. This file records why push is deferred and what a design has to answer, so the question isn't reopened from scratch.

## Background

APNs and FCM deliver only to an app whose platform credentials the sender holds. For an App Store build, those credentials belong to the app's publisher, not to whoever runs a hankoid, so a self-hosted issuer can't push to the published app on its own.
The options are a relay run by the publisher, which every self-hosted issuer would send to, or each operator building and signing their own copy of the app with their own credentials. The reference [approver-app](approver-app.md) is built from a Makefile with the builder's own signing identity, so it could use the builder's own APNs key without a relay; the product app couldn't.
Long polling covers the case where a person is waiting with the app open, which is how the demo and most first uses work. What it can't cover is a request arriving while the phone is in a pocket.

## Proposal

None yet. A proposal taken off hold would define:

- Registration: how an authenticator registers a push token with its issuer, with a proof, and how a revoked authenticator's registrations are dropped.
- The payload: only an opaque issuer handle and request ID, never resource names, paths, requesters, or reasons, so neither the relay nor the platform learns anything. The app always fetches the request from the issuer it enrolled with and decides on the same screen as today; a notification action never decides.
- Delivery: an outbox written in the approvals transaction, a worker with retries and deduplication, and dropping expired requests. Delivery is a hint; the pending list stays authoritative.
- The relay question: whether a publisher-run relay exists, what it can see (opaque routing IDs and nothing else), how an issuer authenticates to it, and how an operator opts in or runs without it. A reference app built with its own credentials needs no relay and should be the first target.
- The same for FCM, if an Android approver exists.

## Rationale

- **On hold, not declined.** Background delivery is useful, and nothing in it conflicts with what's planned. It's deferred because every version for the product app adds a third party or a per-operator app build, and long polling makes the foreground case good without either.

## Compatibility

None while on hold.

## Security

None while on hold. A design must keep the relay unable to approve, authenticate, or read request contents.

## Done criteria

- [ ] Written when this proposal comes off hold.

## Implementation

1. Decide the relay question, then write the proposal.

## Updates

- 2026-12-01: On hold so self-hosted issuers stay self-contained. Foreground long polling in [account-management](account-management.md) and the popup in [approver-app](approver-app.md) replace it for now.
