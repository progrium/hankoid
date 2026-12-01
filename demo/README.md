# Demos

Hands-on walkthroughs of what each implemented proposal in [design/](../design/README.md) built, and a scripted version of each that runs headless as an end-to-end test.
Each proposal's Updates section names its demo; this file has the steps.

| Demo | Proposal | Scripted version |
| --- | --- | --- |
| [Sign in to a web app](#sign-in-to-a-web-app) | [oidc-provider](../design/oidc-provider.md) | `TestOIDCProviderDemo` |
| [Two instances, one code](#two-instances-one-code) | [oidc-postgres-store](../design/oidc-postgres-store.md) | `TestOIDCPostgresStoreDemo` |
| [Sign in a machine](#sign-in-a-machine) | [device-sign-in](../design/device-sign-in.md) | `TestDeviceSignInDemo` |
| [9P through the gateway](#9p-through-the-gateway) | [builtin-gateway](../design/builtin-gateway.md) | `TestBuiltinGatewayDemo` |
| [The design tool](#the-design-tool) | [design-process](../design/design-process.md) | `TestDesignProcessDemo` |

## What's here

- [`hankoid.yaml`](hankoid.yaml): the one config every demo uses. hankoid on http://localhost:8080 with the Postgres store, a web client (`demo-web`), a device client (`demo-cli`), a resource (`files`), and a gateway route to it. Only `alice@example.com` may use them. Its secrets are public: local use only.
- [`rp/`](rp/main.go): a tiny OIDC web app on http://localhost:9000. It signs in with the code flow and PKCE, verifies the ID token, calls userinfo, and shows what it got. It can also redeem the code at another instance and replay it.
- [`ninep/`](ninep/main.go): a tiny 9P2000 server whose only file, `whoami`, reads back the identity the connection attached with, and a 9P-over-WebSocket client (`cat`, `hold`) that gets its token from `hankoid cred get`.
- [`demo_test.go`](demo_test.go) and [`design_test.go`](design_test.go): the scripted versions.

## Setup

Needs Go and Docker. From the repository root:

```sh
docker compose up -d --wait postgres mailpit
go build -o demo/bin/ ./cmd/hankoid ./demo/rp ./demo/ninep
export PATH="$PWD/demo/bin:$PATH"
hankoid oidc genkey -o demo/signing.pem
hankoid migrate up --config demo/hankoid.yaml
hankoid serve all --config demo/hankoid.yaml
```

The startup log names the issuer (`http://localhost:8080/oidc`), device sign-in at `/device`, and the gateway route `/9p/files`.

Then register: open http://localhost:8080/signin, enter `alice@example.com`, take the passcode from Mailpit at http://localhost:8025, choose the username `alice`, and add a passkey when asked. Stay signed in in that browser.

Run the other commands in a second terminal with the same `PATH`.

## Sign in to a web app

[oidc-provider](../design/oidc-provider.md): other apps sign users in with Hanko through hankoid's OIDC provider.

1. Start the web app: `rp`.
2. In a private window (signed out), open http://localhost:9000 and click **Sign in with hankoid**. You land on hankoid's `/signin`, which says you're signing in to continue to Demo web app.
3. In the signed-in window, do the same. You come straight back to the app, which shows the verified ID token's claims (`iss` http://localhost:8080/oidc, `aud` demo-web, `sub` your Hanko user ID, `email`) and userinfo (`preferred_username` alice).
4. Click **Sign out**. hankoid's end-session endpoint checks the ID token hint, ends the Hanko session, and sends you back to the app. http://localhost:8080/account/devices now asks you to sign in.
5. Optional: add `bob@example.com` as a second user and sign in as them; the app gets `error=access_denied`, since `demo-web` admits only alice.

**Scripted:** `TestOIDCProviderDemo` does steps 2 to 4, and checks the landing page, the claims, the redirect after sign-out, and that the Hanko session is gone.

## Two instances, one code

[oidc-postgres-store](../design/oidc-postgres-store.md): authorization codes live in Postgres, so replicas share them and a code works once across all of them.

1. Start a second frontend on the same config and database: `hankoid serve frontend --config demo/hankoid.yaml --frontend-listen 127.0.0.1:8081`.
2. Start the web app so it redeems codes at the second instance and then replays each code at both:
   `rp -token-endpoint http://127.0.0.1:8081/oidc/token -replay http://localhost:8080/oidc/token,http://127.0.0.1:8081/oidc/token`
3. Sign in at http://localhost:9000. The browser went to instance 8080, the app redeemed the code at 8081, and the ID token verifies against 8080's JWKS (both use `demo/signing.pem`). Both replays show `400 invalid_grant`.
4. See the code's row, marked used: `docker compose exec postgres psql -U hanko -c 'SELECT client_id, user_id, expires_at, used_at FROM hankoid.oidc_auth_codes'`. Only the code's SHA-256 is stored.
5. Optional: restart `serve all` between clicking Sign in and finishing it; the code still works.

**Scripted:** `TestOIDCPostgresStoreDemo` does steps 1 to 4.

## Sign in a machine

[device-sign-in](../design/device-sign-in.md): a machine without a browser signs in with a code approved in the browser, and loses access when the device is removed.

1. Sign the machine in: `hankoid login --name demo-laptop ws://localhost:8080/9p/files`. It finds the issuer and the `demo-cli` client in the resource's metadata, prints a link and a code like `BCDF-GHJK`, and waits.
2. Open the link in the signed-in browser. The page names Demo files CLI, the device (demo-laptop), the code, and where the request came from. Check the code and click **Approve**. If your sign-in is older than five minutes, you're asked for your passkey first. The terminal says `Signed in to ws://localhost:8080/9p/files.`
3. Get a token: `hankoid cred get ws://localhost:8080/9p/files` prints `Authorization: Bearer …`.
4. Introspect it as the resource would:
   `curl -s -u files:demo-files-resource-secret -d token="$(hankoid cred get ws://localhost:8080/9p/files | cut -d' ' -f3)" http://localhost:8080/oidc/introspect`
   The answer is `"active":true` with `username` alice, `client_id` demo-cli, and `did`, the device's ID.
5. Open http://localhost:8080/account/devices: demo-laptop is listed. Click **Remove**.
6. Run the curl again: `{"active":false}`. Ask for a fresh token as a refused client would: `echo refused | hankoid cred get ws://localhost:8080/9p/files` exits 1 with `hankoid: not signed in to ws://localhost:8080/9p/files; run: hankoid login …`.
7. Sign in again (steps 1 and 2), then `hankoid logout ws://localhost:8080/9p/files`. The device disappears from `/account/devices`.

**Scripted:** `TestDeviceSignInDemo` does all seven steps. The approval is the same form POST the confirm page makes.

## 9P through the gateway

[builtin-gateway](../design/builtin-gateway.md): a 9P server that knows nothing about OIDC, behind device sign-in, seeing each connection as the signed-in user.

1. Start the backend: `ninep serve`. It listens on 127.0.0.1:5640, where `demo/hankoid.yaml` routes `/9p/files`.
2. Without a token the gateway refuses the handshake and points at the metadata:
   `curl -si -H 'Connection: Upgrade' -H 'Upgrade: websocket' -H 'Sec-WebSocket-Version: 13' -H 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==' http://localhost:8080/9p/files | head -5`
   shows `401` and `WWW-Authenticate: Bearer resource_metadata="…"`.
3. Sign the machine in, as in the last demo: `hankoid login --name demo-9p ws://localhost:8080/9p/files`, and approve.
4. Read the file, claiming to be someone else: `ninep cat -uname mallory ws://localhost:8080/9p/files whoami`. It prints `uname=alice aname=`, with `9P-User: alice` from the gateway on stderr, and the backend logs `attach: uname="alice"`. The gateway replaced the Tattach's uname with the route's identity.
5. Hold a connection open: `ninep hold ws://localhost:8080/9p/files`.
6. Remove demo-9p at http://localhost:8080/account/devices. The held connection ends at once with `closed: 4401`, and `ninep cat` now fails the handshake with 401.

**Scripted:** `TestBuiltinGatewayDemo` does steps 1 to 6.

## The design tool

[design-process](../design/design-process.md): proposals with checked frontmatter, and a tool that lists, graphs, and checks them.

1. `go run ./tools/design list` shows every proposal with its status; `--status draft` narrows it.
2. `go run ./tools/design graph` prints the dependency graph as Mermaid: oidc-provider, then oidc-postgres-store, device-sign-in, and builtin-gateway.
3. `go run ./tools/design log device-sign-in` shows the commits that changed its status and branch.
4. In a scratch branch, `go run ./tools/design new demo-widget --title "A demo widget"` starts a draft named demo-widget from the template, and `check` passes.
5. Break it: set `depends: [no-such-proposal]`, or `depends: [42]`, or `status: implemented`. Each time `check` exits 1 and names the problem. Undo it and `check` passes again. Delete the draft.

**Scripted:** `TestDesignProcessDemo` does all five steps in a scratch git repository with a copy of `design/`. It doesn't need Postgres.

## Running the scripted demos

```sh
HANKOID_TEST_DATABASE_URL='postgres://hanko:hanko@localhost:5432/hanko?sslmode=disable' go test -v ./demo
```

They build hankoid, `rp`, and `ninep`, create a scratch database beside the one in `HANKOID_TEST_DATABASE_URL` (so the role needs `CREATEDB`), and start `serve all` from `hankoid.yaml` on free ports, so they don't collide with a running demo or `./dev`. CI runs them as part of `go test ./...`.

What they skip: the browser is an HTTP client, and signing in with a passkey or a passcode is replaced by a session that Hanko's admin API creates for alice (`POST /sessions`). Everything after that, from `/oidc/authorize` and `/device` to the gateway, is the same code path the walkthroughs use. `-short` skips them.
