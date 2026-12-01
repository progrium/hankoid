# Design process

Changes to hankoid's design go through proposals: one Markdown file per change in this directory, with frontmatter that `go run ./tools/design` validates and summarizes.
The spec, the files under [spec/](../spec/), describes hankoid as built. Proposals say what changes and why; the spec says what exists.
The order of work comes from the dependency graph between proposals, not from milestones.

This README is how hankoid applies the workflow. It's adapted from [h9x's](https://github.com/progrium/h9x/tree/main/design), was adopted by the [design-process](design-process.md) proposal, and changes to it go through proposals too.

## Principles

- **Facts are stored, state is computed.** Frontmatter records only facts (status, dependencies, branches, and issue number). Whether a proposal is ready, in progress, or stalled is derived from those facts and from git.
- **Proposals are permanent and named by slug.** A slug never changes and is the only way a proposal is referenced: in `depends`, links, commits, and PRs.
- **Bodies describe intent, not progress.** Progress lives in status, `branch`, Done criteria checkboxes, and dated Updates notes.
- **Decisions stay findable.** Declined and superseded proposals stay here with their reasons.
- **CI enforces the rules.** `check` runs on every PR.

## Files

| File | Holds | Who edits it |
| --- | --- | --- |
| [`../spec/`](../spec/) | hankoid as built: the commands, config, protocols, and stored state other tools and operators rely on | The PR that finishes a proposal |
| `README.md` (this file) | The workflow as hankoid applies it | A proposal that changes the process |
| [`TEMPLATE.md`](TEMPLATE.md) | The sections a new proposal starts from | A proposal that changes the process |
| `<slug>.md` | One proposal: what changes, why, and how it's proven | Its authors, under the rules below |
| [`../AGENTS.md`](../AGENTS.md) | The rules AI agents follow | A proposal that changes the process |
| [`../tools/design/`](../tools/design/) | The tool | A proposal that changes the process |

## When a proposal is needed

Write one before changing any of hankoid's public surfaces:

- **CLI:** the commands hankoid adds or replaces (`serve frontend`, `serve all`, `oidc`, `login`, `cred`, `logout`, `version`, `license`), their flags, defaults, and exit codes.
- **Config:** hankoid's keys in the Hanko config file (`server.frontend`, `oidc`, `gateway`), their defaults, validation, and environment overrides, and which of Hanko's own sections hankoid reads.
- **HTTP routes:** the frontend's pages and APIs (`/signin`, `/admin`, `/account`, `/device`), what it proxies to Hanko, and the headers, cookies, and CSRF rules they rely on.
- **The OIDC provider:** discovery, endpoints, grants, client authentication, token formats and claims, error codes, and signing keys.
- **The resource contract:** introspection, the revocations feed, protected-resource metadata, and tickets, which 9P servers and other resources build on.
- **The 9P gateway:** the handshake, what it does to 9P messages, close codes, and the identity it sends.
- **Stored state:** the `hankoid` Postgres schema, its migrations, and what's kept in it; the credentials file `hankoid login` writes.
- **Access and security defaults:** access rules, who may use `/admin`, startup checks, CSPs, and vendored scripts.
- **Hanko:** what hankoid needs from Hanko (its APIs, config, and session cookie) or a change to how it embeds Hanko. Bumping the Hanko module for fixes doesn't need one.
- **Distribution:** the Docker image, `deploy/config.yaml`, and the compose setup.
- **This process:** this README, the template, `tools/design`, the design check job, and `AGENTS.md`.

Bug fixes, workarounds, performance work that doesn't change behavior, internal refactors, and test-only changes don't need one; put their reasoning in code comments and commit messages.
A bug fix that changes documented behavior does need one. When in doubt, draft one: a short proposal costs little.

## Proposals

A proposal is `design/<slug>.md`: frontmatter, then the sections in [TEMPLATE.md](TEMPLATE.md).

### Slugs

Lowercase words of letters and digits joined by dashes, starting with a letter, unique, and never changed. Proposals are referred to only by slug, never by issue number.

### Frontmatter

```yaml
---
issue: 42
slug: device-sign-in
title: Device sign-in for machines without a browser
status: accepted
created: 2026-11-09
authors: [progrium]
depends: [oidc-postgres-store]
areas: [oidc, device]
branch: [device-flow]
superseded-by:
---
```

| Field | Required | Meaning |
| --- | --- | --- |
| `issue` | no | The GitHub issue number, once one is filed |
| `slug` | always | Its permanent name, and its file's |
| `title` | always | Also the issue title, after `proposal: ` |
| `status` | always | One of the statuses below |
| `created` | always | `YYYY-MM-DD` |
| `authors` | always | GitHub logins |
| `depends` | always, may be `[]` | Proposals, by slug, that must be implemented first |
| `areas` | no | Free-form tags for filtering, such as `oidc`, `device`, `gateway`, `admin`, `storage`, and `cli` |
| `branch` | once work starts; `[main]` once implemented | The git branches where its work lives |
| `superseded-by` | when superseded | The replacing proposal's slug |

The syntax is a strict subset of YAML: one `key: value` per line, scalars or flow lists (`[a, b]`), and no blank lines, comments, nesting, quoting, or multi-line values.
A value can't contain `: ` or ` #`, start with a YAML indicator (``-?:,[]{}#&*!|>'"%@` ``), or be a word YAML reads as a boolean or null (`yes`, `no`, `true`, `null`, and so on).
`check` rejects anything a full YAML parser could read differently.

### Sections

1. **Title.** `# Proposal: <title>`.
2. **Abstract.** A short summary; it becomes the issue body.
3. **Background.** The problem, and what exists today.
4. **Proposal.** A precise statement of the change. What changes, never what's built so far.
5. **Rationale.** Alternatives and trade-offs, including rejected ones.
6. **Compatibility.** Effects on the public surfaces listed above.
7. **Security.** What a client, a resource, or a signed-in user can newly do or reach, and what stops misuse. "None" with a reason is fine.
8. **Done criteria.** A checklist of the demo commands and test cases, by name, that prove it.
9. **Implementation.** The steps, in order.
10. **Open issues.** Unanswered questions; deleted when there are none.
11. **Updates** or **Declined.** Added once decided: dated notes, or the reason for declining.

Write one line per paragraph, so diffs stay line-oriented. A proposal whose parts finish at different times is split into one proposal per part, linked by `depends`.

### Done criteria

Each top-level item is a checkbox: `- [ ]` not done, `- [x]` done, or `- [~]` waived with the reason after the item (`- [~] Passes against a pooled Postgres. Waived: CI has no pooler.`).
Items can have indented notes or sub-items. Checking or waiving an item is the one edit allowed to an accepted proposal's body.

Name tests as `go test` does, `TestDeviceFlow` in `oidc`, so the Done criteria item and the test can be found by text. Tests that need Postgres run when `HANKOID_TEST_DATABASE_URL` is set, as it is in CI.

### Statuses

| Status | Meaning |
| --- | --- |
| `draft` | Being written. No issue needed. |
| `proposed` | Filed as an issue for feedback. Optional. |
| `accepted` | Decided and ready, but nobody is working on it now. Optional. |
| `implemented` | On main, every Done criteria item checked or waived, and the spec describes it. |
| `declined` | Decided against; has a Declined section with the reason. |
| `hold` | Paused, with the reason on the issue or in an Updates note. |
| `superseded` | Replaced by the proposal in `superseded-by`. |

A draft can move to any other status, and a proposed proposal to any but `draft`. A proposal can go from `draft` straight to `implemented` when a person directed the work and it's done. Status changes ride in the PR that makes them.

Computed states, never stored:

- **ready:** accepted, no branch, and every dependency implemented.
- **in progress:** not yet decided (not implemented, declined, or superseded), with a branch that had a commit in the last 7 days.
- **stalled:** not yet decided, with branches that haven't, or that no longer exist.

Computed states read `refs/remotes/origin/*` and local branches, so run `git fetch origin` before trusting them.

## Flow

1. **Draft.** `go run ./tools/design new <slug> --title "..."` copies the template with frontmatter filled in. A spike for a draft is fine; record its branch in `branch`.
2. **Optionally propose.** File a GitHub issue titled `proposal: <title>` with the Abstract and a link to the file, then set `issue` and `status: proposed` in one commit. Discussion happens on the issue; the doc is revised in commits.
3. **Review.** The person directing the work reads the whole doc before it's accepted or built.
4. **Optionally accept.** If it's decided but nobody is starting it yet, set `status: accepted`.
5. **Build on a feature branch**, listed in `branch`. Each PR updates Done criteria, `depends` if a dependency turns up, and dated Updates notes.
6. **Finish.** The PR that completes the proposal updates the spec, checks off or waives every Done criteria item, and sets `status: implemented` and `branch: [main]` in its last commit, so a squash merge carries both.
7. **After merge.** Close the proposal's issue, if it has one, or let the PR close it with "closes #N".

`implemented` requires exactly `branch: [main]`, and `main` is allowed only on an implemented proposal.

### After acceptance

An accepted proposal's body isn't edited except to check or waive Done criteria. A refinement gets a dated Updates note; a change in design gets a new proposal that supersedes the old one or is added to its `depends`.
The spec never describes unbuilt features, and proposals aren't updated to describe the current system.

### Declining and superseding

To decline, set `status: declined` and add a dated `## Declined` section saying why, linking the discussion, and naming what would change the answer. To reconsider, write a new proposal that answers it. A draft nobody needs can be deleted.
To supersede, set `status: superseded` and `superseded-by: <new-slug>`.

### Issues

An issue is optional and exists only for feedback; the file is the source of truth. Close it as completed when the proposal is implemented, or as not planned when it's declined or superseded.

## Tooling

[tools/design](../tools/design/main.go) implements the workflow with only the Go standard library and git. Run `go run ./tools/design help` for usage.

| Command | Does |
| --- | --- |
| `list [--status S] [--area A]` | Table of slug, issue, status, computed state, and title |
| `ready` | Accepted proposals with no branch and every dependency implemented |
| `graph` | The dependency graph, as Mermaid |
| `new <slug> [--title T] [--author LOGIN]` | Starts a draft from the template |
| `log <slug>` | Its status and branch changes, with their commits |
| `check` | Validates proposals and links |

### What check enforces

`check` fails on: unparseable frontmatter, unknown keys, missing required fields, unknown statuses, and bad dates; a file not named for its slug, duplicate slugs or issue numbers, and a slug starting with a digit without an issue; references by number or to unknown slugs in `depends` or `superseded-by`; links from Markdown files to files under `design/` that don't exist; dependency cycles; an implemented proposal depending on an unimplemented one; an accepted proposal depending on a declined one; `proposed` without `issue`; `declined` without a Declined section; `superseded` without `superseded-by`; `implemented` without `branch: [main]`, or `main` on anything else; and Done criteria items that aren't checkboxes, or open items on an implemented proposal.

It warns when a proposed or accepted proposal has every Done criteria item checked or waived, and when a branch in `branch` can't be found.

It skips `testdata/` directories when scanning for links. The rules are tested by the fixtures in `tools/design/testdata/check`, which `go test ./tools/design` runs.

## CI

The `design` job in [ci.yml](../.github/workflows/ci.yml) runs `check` on every PR and push to main, with every branch tip fetched shallowly so it can find each proposal's branch. The `test` job runs `go vet` and `go test ./...` with a Postgres service, so the store's tests run too.

## Local choices

- Stalled after **7 days** without a commit.
- No signatures. A proposal's `authors` and its PR history say who stands behind it.

Not adopted yet, to keep the tooling small: a generated status index, commands that file and close issues, and checks that test names in Done criteria exist. Each can be added later with a proposal.
