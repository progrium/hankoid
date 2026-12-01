---
slug: design-process
title: Proposal-driven design process
status: implemented
created: 2026-12-01
authors: [progrium]
depends: []
areas: [process]
branch: [main]
---

# Proposal: Proposal-driven design process

## Abstract

Adopt h9x's proposal-driven design process: one Markdown proposal per design change in `design/`, the spec under `spec/` describing hankoid as built, a small in-repo tool (`go run ./tools/design`) that validates and summarizes proposals, and a CI job that enforces the rules. hankoid's existing design docs become proposals, and its reference docs become the spec.

## Background

hankoid's design lived in several places: `oidc/PLAN.md` was the design record for the OIDC provider, with "Status" notes added as parts were built; the Postgres store and device sign-in were planned in documents outside the repository; and the reference docs were `oidc/README.md`, `gateway/README.md`, `webui/NOTES.md`, and the main README. Nothing said how a design change is written, decided, or finished, and nothing checked it.
h9x has a process adapted from hyper9's, with a tool to start from, and hankoid's work already follows its shape: a plan, a review by the person directing the work, one PR, and docs that describe what was built.

## Proposal

Add the process described in the [design README](README.md):

- `spec/` describes hankoid as built: [config](../spec/config.md), [commands](../spec/cli.md), [the OIDC provider](../spec/oidc.md), [the gateway](../spec/gateway.md), [stored state](../spec/storage.md), and [the admin UI](../spec/admin-ui.md).
- `design/` holds the process README, `TEMPLATE.md`, and one `<slug>.md` per proposal.
- Proposal frontmatter is a strict YAML subset with the keys, statuses, and computed states the README defines.
- `tools/design`, run as `go run ./tools/design <command>`, provides `list`, `ready`, `graph`, `new`, `log`, and `check`, using only the Go standard library and git.
- The `design` job in `ci.yml` runs `check` on every PR, and a `test` job runs `go vet` and `go test ./...` against a Postgres service.
- `AGENTS.md` restates the rules for AI agents.

The existing docs move:

| From | To |
| --- | --- |
| `oidc/PLAN.md` | [oidc-provider](oidc-provider.md), implemented, with its "Status", "Implementation notes", and "Security hardening" parts as dated Updates |
| The Postgres store plan | [oidc-postgres-store](oidc-postgres-store.md), implemented |
| The device flow plan | [device-sign-in](device-sign-in.md) and [builtin-gateway](builtin-gateway.md), implemented |
| The wanix.io linking design | [wanix-linking](wanix-linking.md), a draft |
| `oidc/README.md` | [spec/oidc.md](../spec/oidc.md) |
| `gateway/README.md` | [spec/gateway.md](../spec/gateway.md) |
| `webui/NOTES.md` | [spec/admin-ui.md](../spec/admin-ui.md) |
| The main README's configuration reference | [spec/config.md](../spec/config.md); the README keeps a short example |

`spec/cli.md` and `spec/storage.md` are new, written from the code.

## Rationale

The same process as h9x's, so both repositories read alike, with the parts that name Zig, h9x's surfaces, and its CI swapped for hankoid's.
The tool is a port of h9x's `tools/design.zig` to Go with the same rules and messages, so it builds with the toolchain hankoid already needs, and a PR that changes a rule changes the checker in the same diff.
It has no tests of its own: it's small and type checked, and `check` running on every PR exercises it. h9x's fixtures can be ported if a rule ever needs pinning down.
A strict YAML subset instead of a YAML library keeps the parser small and makes `check` reject anything another parser could read differently. Storing only facts and computing state from git avoids an "in progress" status that goes stale.
The older plans become `implemented` proposals rather than being deleted, so their reasons stay findable. Where the build differed from the plan, the difference is a dated Updates note, not an edit to the plan, so each proposal reads as what was decided and then what happened. Their Done criteria name the tests that prove them, checked against the code as it is now.
The linking design stays a draft: it's mostly about Wanix, and its hankoid parts haven't been reviewed or split into proposals.
There was no design doc for the Cloud Run deployment, so it has no proposal.

## Compatibility

None for hankoid's users: no change to commands, config, routes, or stored state.
For contributors, design changes now need a proposal, as listed in the README. Links to `oidc/README.md`, `oidc/PLAN.md`, `gateway/README.md`, and `webui/NOTES.md` now point into `spec/` and `design/`.

## Security

None: the check job only reads the repository, and the tool writes only the file `new` creates.

## Done criteria

- [x] `go run ./tools/design check` passes on the repository.
- [x] `list`, `ready`, `graph`, `new`, and `log` work on the repository.
- [x] The `design` and `test` CI jobs and `AGENTS.md` are in place.
- [x] The existing design docs are proposals, and the reference docs are the spec.

## Implementation

1. Add the README, the template, and this proposal.
2. Port `tools/design.zig` to `tools/design`.
3. Add the CI jobs and `AGENTS.md`.
4. Convert the existing design docs into proposals, checked against the code.
5. Move the reference docs into `spec/`, and add `cli.md` and `storage.md`.

## Updates

### 2026-12-01: demo

A walkthrough and a scripted version, in [demo/README.md](../demo/README.md#the-design-tool).

- **Walkthrough:** `list`, `graph`, and `log` on the repository; `new` starts a draft that passes `check`; then an unknown dependency, a dependency by issue number, or `status: implemented` without `branch: [main]` each make `check` exit 1 and name the problem.
- **Scripted:** `TestDesignProcessDemo` in `demo`, in a scratch git repository with a copy of `design/`. It needs no database.
