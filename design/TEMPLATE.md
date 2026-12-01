---
slug: example
title: [Title]
status: draft
created: 2026-01-01
authors: [login]
depends: []
branch: []
---

# Proposal: [Title]

## Abstract

A short summary. It becomes the body of the proposal's issue.

## Background

The problem, and what exists today. Link the relevant parts of the spec, under `spec/`.

## Proposal

A precise statement of the change: what changes, never what's built so far.

## Rationale

Alternatives and trade-offs, including the rejected ones, so the question isn't asked again.

## Compatibility

Effects on hankoid's public surfaces: CLI commands, flags, and exit codes, config keys and environment variables, HTTP routes, the OIDC provider's endpoints, grants, and tokens, the resource contract, the 9P gateway, the `hankoid` schema and the credentials file, access and security defaults, what hankoid needs from Hanko, and distribution.

## Security

What a client, a resource, or a signed-in user can newly do or reach, and what stops misuse. "None" with a reason is fine.

## Done criteria

- [ ] A test (`TestName` in its package) or demo that proves part of the change.

## Implementation

1. The steps, in order.

## Open issues

Unanswered questions. Delete this section when there are none.
