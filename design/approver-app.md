---
slug: approver-app
title: A single-file iPhone app that approves on a trusted device
status: draft
created: 2026-12-01
authors: [progrium]
depends: [trusted-devices, approvals, native-clients, account-management]
areas: [approvals, ios, demo]
branch: []
---

# Proposal: A single-file iPhone app that approves on a trusted device

## Abstract

Add hankoid Approver, a reference and demo iPhone app that is a [trusted-devices](trusted-devices.md) authenticator. It signs in to an issuer with the code flow and PKCE, enrolls a Secure Enclave P-256 key with that issuer, lists the [approvals](approvals.md) requests it may decide, pops up new ones while it's open by long polling, shows each exact request, and signs a `hankoid-approval+jwt` decision after Face ID. It also shows the account's activity and the grants its user is involved in, and can end a grant, through [account-management](account-management.md)'s APIs. It speaks exactly the protocol the reference CLI authenticator speaks, and is checked against the same test vectors. The whole app is one Swift file, built with `swiftc` from a Makefile, an `Info.plist`, and `codesign`, with no Xcode project, the way [NineSwift](https://github.com/progrium/NineSwift) builds NineExplorer. It installs to the iOS Simulator or a real iPhone with `make`. The same file also compiles into a macOS command-line self-test, so its protocol code runs headless against a real hankoid in CI.

## Background

[trusted-devices](trusted-devices.md) defines authenticators: per-issuer ES256 keys enrolled after a fresh sign-in in the browser, proofs on every call (`Authenticator-Proof`, `typ: hankoid-authenticator+jwt`), a challenge per decision, and signed decisions (`typ: hankoid-approval+jwt`). It ships `hankoid authenticator enroll`, `approve`, and `list` with a file key, so its demo plays bob's phone in a terminal, and it names hankoid's native mobile app as the main authenticator, out of its own scope.
That leaves the protocol without a phone. Nothing yet shows that it works with a key that can't leave the Secure Enclave, that DER signatures convert cleanly, that one app can hold keys for several issuers, or that the checks before signing are practical on a small screen. A reference app answers those, gives the demo a real phone, and gives the eventual product app working code to start from.
NineSwift shows a way to build Apple apps that suits a reference: near single-file sources, a Makefile that runs `swiftc` per platform, one `Info.plist` template edited with `plutil`, ad hoc or profile-based `codesign`, and `xcrun simctl` and `xcrun devicectl` to install and launch. There's no `.xcodeproj` to read or merge, and the build is a few dozen readable lines.
An iPhone app can only run the code flow as a public client with a private-use redirect scheme, which the provider refuses today; [native-clients](native-clients.md) allows it.

## Proposal

### What it is

- **hankoid Approver**, bundle ID `xyz.progrium.hankoid.approver` by default, iPhone only, iOS 17 or later. It's a reference and demo client, distributed as source; it isn't submitted to the App Store and isn't the product app.
- It does four things: add an issuer (sign in, then enroll), list and decide requests, show each account's activity and grants and end grants, and remove an issuer from the phone. It doesn't request approvals, sign in to resources, or manage devices, machines, or other authenticators. The only token it keeps is a refresh token per account for reading its lists.
- It uses only Apple's frameworks: SwiftUI, CryptoKit, LocalAuthentication, AuthenticationServices, and Security. No packages.

### Files

Everything lives in `apps/approver/`:

| File | Holds |
|---|---|
| `Approver.swift` | The whole app: protocol client, keys, storage, views, and the self-test entry point. Aimed at about 1,500 lines. |
| `Info.plist` | The bundle's plist, with `__BUNDLE_ID__` and `__PLATFORM__` placeholders the Makefile fills in |
| `Makefile` | Builds, signs, installs, and runs it |
| `README.md` | Building, running on the Simulator and on an iPhone, and the demo |

`Approver.swift` is ordered by `// MARK:` sections, each usable on its own when reading:

| Section | Contents |
|---|---|
| JSON | A strict decoder for the request bytes: refuses duplicate keys, unknown fields, and bodies over 8 KB |
| JOSE | base64url, the RFC 7638 thumbprint, compact JWS building, ES256 signatures as raw `r‖s`, and RS256 ID token verification against the issuer's JWKS |
| Client | `HankoidClient`: discovery, the code flow, enrollment, proofs, listing, challenges, and decisions |
| Checks | `checkClaims`, the trusted-devices checks before signing, as one pure function |
| Keys | `ApproverKey`: a Secure Enclave key on a phone, a software key in the Simulator and the self-test |
| Store | Accounts and their keys, in the Keychain |
| Views | SwiftUI screens, compiled out of the self-test |
| App | `@main`, deep links, and the Simulator smoke mode, compiled out of the self-test |
| Selftest | The macOS command-line entry point, only with `-D HANKOID_SELFTEST` |

### Accounts

An account is one enrolled authenticator: issuer, authenticator ID, Hanko user ID and username, label, capabilities, thumbprint, and a key reference. One app holds any number, several per issuer if a person has several Hanko users, and never shares a key between them.
Each account's metadata is a Keychain generic-password item, its refresh token another, and its key a separate item, both `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` and not synchronizable, so neither is in backups or iCloud Keychain. A new phone, or a restored one, enrolls again.
A Secure Enclave key's `dataRepresentation` is an opaque handle only that phone's Secure Enclave can use; storing it is how CryptoKit keeps such keys.

### Reading without Face ID

The key needs Face ID for every signature, so the app never uses it just to read. Every read goes out with the account's access token for `hankoid-authenticators` and an `Authenticator: {authenticator ID}` header, as [account-management](account-management.md) defines: the pending list and its long poll, one request, grants, and activity.

- The access token is refreshed with the refresh token when it's within 60 seconds of expiry, or after a 401 `invalid_token`, once. Refresh rotates the refresh token, as [device-sign-in](device-sign-in.md) does, and the app saves the new one before using the new access token.
- If refreshing fails, the sign-in was removed at `/account/devices` or expired. The account shows "Sign in again to see new requests" and a button that repeats step 2 of Adding an issuer only; the key and the enrollment are untouched, and the app keeps refusing nothing it would otherwise sign.
- The key signs only proofs for calls that change something (a challenge, ending a grant, enrollment polling) and signed decisions, each after Face ID.

### Keys

On a phone, each enrollment creates a new `SecureEnclave.P256.Signing.PrivateKey` with access control `[.privateKeyUsage, .biometryCurrentSet]`: signing needs Face ID or Touch ID from a currently enrolled face or finger, with no passcode fallback, and changing the enrolled biometrics invalidates the key. The app then shows the account as needing to be added again.
In the Simulator, which has no Secure Enclave, the key is a CryptoKit `P256.Signing.PrivateKey` stored in the Keychain, and the app asks `LAContext` for biometrics before each signature. The label gets " (Simulator)" appended. The server can't tell the difference, as [trusted-devices](trusted-devices.md) says, so this is a demo convenience, not an assurance level.
CryptoKit's `ECDSASignature.rawRepresentation` is already the 64-byte `r‖s` form ES256 needs. `derRepresentation` is never used for a JWS, and the self-test checks the conversion against the vectors.

### Adding an issuer

The **+** button, or a deep link `xyz.progrium.hankoid.approver:/add?issuer=<url>`, opens the Add screen.

1. **Issuer.** The person types the hankoid's address, for example `localhost:8080` or `id.example.com`. The app tries `https://` and, for loopback hosts only, `http://`, appends `/oidc` if missing, and fetches `{issuer}/.well-known/openid-configuration`. It refuses the issuer unless `issuer` matches exactly, `hankoid_authenticators_endpoint` is present, and every endpoint it will call is under the same origin. An advanced field sets the client ID, `hankoid-approver` by default.
2. **Sign in.** It runs the code flow with PKCE (`S256`), `state`, and `nonce`, for the scopes `openid profile offline_access`, with redirect `xyz.progrium.hankoid.approver:/oidc/callback`, in an `ASWebAuthenticationSession` with `prefersEphemeralWebBrowserSession = false`, so the person signs in with a passkey or passcode in a sheet that shares Safari's cookies. It redeems the code with `resource={issuer}/authenticators` and verifies the ID token (below). It keeps `sub`, `preferred_username`, and the refresh token, and discards the ID token. The refresh token is how the app reads its lists without Face ID; see Reading without Face ID.
3. **Enroll.** It generates a key, then calls `POST /oidc/authenticators/enrollments` with the JWK, a label (default "{username}'s iPhone", editable), and capabilities (default `approve:*` and `manage`; an advanced list takes resource IDs for `approve:<id>` and can leave out `manage`), and a proof whose `iss` is the thumbprint.
4. **Confirm.** It shows the user code and the fingerprint (the first and last 4 bytes of the thumbprint, in hex) in large type with "Check that the browser shows the same code and fingerprint", then opens `verification_uri_complete` in a second `ASWebAuthenticationSession`. Because the person signed in moments ago in the same cookie store, the page's fresh sign-in rule is usually already met. Meanwhile it polls `GET /oidc/authenticators/enrollments/{id}` with a proof, honouring `interval` and `slow_down`.
5. **Done.** When the poll returns the authenticator, the app checks that `issuer` is the issuer it discovered and that `user.id` is the `sub` it signed in as, closes the browser sheet, and saves the account. If the user differs, someone confirmed on another account: the app deletes the key, saves nothing, and says "Confirmed on {username}'s account, not {expected}. Remove it at /account/authenticators." with a link. Cancelled or expired enrollments delete the key and say so.

**Verifying the ID token.** The app checks the ID token as OIDC Core §3.1.3.7 says, signature included:

- The header's `alg` must be `RS256`, the one value hankoid's discovery lists, and `typ`, if present, `JWT`. A header with `jku`, `jwk`, `x5u`, `x5c`, or `crit` is refused.
- The key comes from the discovery document's `jwks_uri`, which must share the issuer's origin. The app picks the key whose `kid` matches the header's, with `kty` `RSA` and, if present, `use` `sig` and `alg` `RS256`, and refuses a modulus under 2048 bits. If no key matches, it fetches the JWKS once more, for a key rotated since the last fetch, and then gives up.
- The Security framework has no JWK import, so the app encodes `n` and `e` as a PKCS #1 `RSAPublicKey` in DER (a few lines: a `SEQUENCE` of two `INTEGER`s, with a leading zero byte where the high bit is set), creates the key with `SecKeyCreateWithData` (`kSecAttrKeyTypeRSA`, `kSecAttrKeyClassPublic`), and verifies the signature over `header.payload` with `SecKeyVerifySignature` and `.rsaSignatureMessagePKCS1v15SHA256`.
- Then the claims: `iss` equals the discovered issuer, `aud` contains the client ID (and `azp`, if present, equals it), `nonce` equals the one the app sent, `exp` is in the future and `iat` not more than 5 minutes in the future, with 30 seconds of skew.

Any failure stops adding the issuer with "{host} sent a sign-in the app couldn't verify", and nothing is saved. The JWKS is cached only for that sign-in.

Signing in is only how the app learns which account it's enrolling for and gets a fresh browser session for the confirm page. It makes the app no more trusted; only the confirmed enrollment does, as [trusted-devices](trusted-devices.md) defines.
If the app is closed during step 4, it resumes polling on the next launch with the saved key until the enrollment expires.

### Requests

The main screen lists requests from every active account, grouped by account, newest first. While the app is in the foreground, on any screen, it keeps one long poll open per account, `GET /oidc/authenticators/approvals?wait=25&watch=<token>` from [account-management](account-management.md), and sends the next one as soon as each answers. After an error, or an answer that came back early with nothing changed, it waits the answer's `interval` (at least 3 seconds) first. Pull to refresh sends one without `watch`, which answers at once. All of this stops when the app goes to the background, and on returning to the foreground each account is fetched at once without `watch`. There are no push notifications; see [approval-push](approval-push.md).
Each row shows the resource name, the action labels, the requester, and a countdown to expiry. Expired rows disappear.
For each entry the app decodes `request` strictly, computes its SHA-256 itself, and drops the entry with "A request from {issuer} couldn't be verified" if the hash differs from `request_hash`, or if `display` names an action that isn't in the request. Everything decided on later comes from the decoded request; `display` only supplies names and labels.

### Deciding

Tapping a request opens a screen laid out like the browser's confirm screen in [approvals](approvals.md):

- Titled **Approve access**, with the resource's name, the requester (user, device name and client, or machine name and owner), "This is your own request" when `display` says so, the actions as toggles with their labels, the duration, the time left, the requester's IP, and the reason under "They say", in quotation marks, as the requester's words.
- The person can switch actions off and pick a shorter duration from the steps below the asked one (1, 5, 15, 30 and 60 minutes, then hours), but not add actions or lengthen it. **Approve** is disabled with no actions left. **Deny** is the leading button, and neither is the default.
- The account's issuer and label are in the footer, so a person with several accounts sees which one is deciding.

Deciding, for **Approve** or **Deny**:

Before step 1 the app evaluates one `LAContext` for biometrics, with the reason "Approve Send changes on web for 5 minutes" (or "Deny … "), and passes it to the key for both the challenge's proof and the decision's signature, so a decision is one Face ID prompt, not two.

1. `POST /oidc/authenticators/approvals/{id}/challenge` with a proof and `{revision, result, actions, duration_seconds}` (a deny sends no actions or duration).
2. `checkClaims` runs every check before signing in [trusted-devices](trusted-devices.md): `iss` and `sub` are the account's, `aud` is `{issuer}/authenticators/approvals/{id}/decision` for this account's issuer, `request_id`, `request_revision` and `request_hash` match the decoded request on screen, `decision` equals what the person chose, `exp - iat` is at most 300 seconds, and there are no other claims. Any failure shows "The server asked to sign something different from what's shown. Nothing was signed." and signs nothing.
3. It signs header `{"typ":"hankoid-approval+jwt","alg":"ES256","kid":<thumbprint>}` and the claims exactly as received. On a phone, the Face ID prompt already passed with that context named the decision, so the system prompt itself said what was being signed.
4. `POST …/{id}/decision` with the compact JWS as `application/jose` and no proof header.
5. It shows the answer: "Approved: write for 5m" or "Denied". If the answer is lost, it reads `GET /oidc/authenticators/approvals/{id}` and shows that; it never signs the same challenge twice.

Errors are shown in plain words and never retried by signing again: `conflict` and `challenge_used` reload the request, 410 says it expired, 404 says it's no longer yours to decide, and `invalid_proof` says the server refused the signature.
`authenticator_revoked` on any call marks the account revoked, deletes its key, and shows "This iPhone was removed from {username}'s account on {host}. You can still approve in the browser, or add it again." with a link to the request's `approval_uri` when there is one.

### New requests while open

When a long poll returns a request ID the app hasn't shown before, and the app is in the foreground, it shows a banner at the top of whatever screen is open, with a light haptic tap:

- The banner reads "{requester} wants {action labels} on {resource} for {duration}", using the decoded request and `display` checked as above, and the account's issuer below it when the app holds more than one account.
- Its only button is **Review**, which opens the request's decision screen. Swiping it away or letting it fade after 8 seconds leaves the request in the list. The banner never approves or denies, and there's no shortcut that does.
- Several requests arriving together show one banner, "{n} new requests", whose **Review** opens the list.
- A banner isn't shown for a request the person is already looking at, or while a decision is being signed; the request just appears in the list. A request that leaves the list before it's reviewed closes its banner.
- The IDs it has shown are kept in memory only, so after a relaunch every pending request counts as new once.

### Activity and grants

Each account with the `manage` capability has two more screens, reached from its row on the main screen:

- **Grants** lists `GET /oidc/authenticators/grants` for the account, active first, with the resource, actions and any "only under" paths, the principal (user and device, or machine and owner), who approved it, and a countdown to expiry. Tapping one shows the whole grant. **End now** is shown when `can_end` is true; it asks "End this grant? {principal} loses {actions} on {resource} at once.", then calls `POST …/grants/{id}/end` and shows the answer. Ending needs a proof, so it's one Face ID prompt with the reason "End {actions} on {resource}". Both lists are read with the account's access token, without Face ID.
- **Activity** lists `GET /oidc/authenticators/activity`, 50 events at a time, loading the next page with `next_cursor` as the person scrolls, with a filter for approvals, grants, and devices and machines. Each row shows the time, what happened in plain words, who did it and through what ("bob on bob's iPhone"), and the IP. Pull to refresh starts again from the first page.

Neither screen is cached between launches; both say when they were loaded, and refresh when opened. An account without `manage` shows "This iPhone can't see activity. Add it again with activity turned on to see it here." instead.

### Removing an issuer

Swiping an account offers **Remove from this iPhone**, which deletes its key and metadata and then opens `{public_url}/account/authenticators`, where the person revokes it. The app can't revoke on its own, because [trusted-devices](trusted-devices.md) revokes only from a signed-in browser.

### Deep links

The app handles one scheme, `xyz.progrium.hankoid.approver`: `:/oidc/callback` for the code flow (through `ASWebAuthenticationSession`, never `onOpenURL`), `:/add?issuer=` to start adding an issuer, and `:/approve?issuer=&id=` to open a request's screen if an account for that issuer can see it. A deep link only ever opens a screen; it never decides, signs, or enrolls.

### Demo diagnostics

Builds with `DEMO=1`, the default, have a **Diagnostics** screen, reached from a toolbar button, for the demo's tampering step:

- The last signed decision's compact JWS, with **Copy**, and **Resend last decision**, which posts it again and shows the server's answer.
- **Sign with an unenrolled key** on a pending request: gets a real challenge, then signs it with a throwaway P-256 key, posts it, and shows the answer.
- Each account's thumbprint, authenticator ID, capabilities, and issuer.

Neither action can do more than a network attacker who saw a decision could, so they're safe in a demo build. `make ios-app DEMO=0` compiles them out.

### Info.plist

On top of NineSwift's iOS keys: `NSFaceIDUsageDescription` ("Face ID confirms each approval you sign."), `CFBundleURLTypes` with the one scheme, `UIDeviceFamily` `[1]`, portrait only, `MinimumOSVersion` 17.0, and `NSAppTransportSecurity` with `NSAllowsLocalNetworking` so the Simulator can reach `http://localhost:8080`. Anything that isn't local still needs `https`, as hankoid's own rules require.

### Building

The Makefile follows NineSwift's: no Xcode project, Xcode installed only for the SDKs and tools.

| Target | Does |
|---|---|
| `make ios-app` | `build/iOS-$(IOS_PLATFORM)/Approver.app`: `xcrun --sdk iphonesimulator` or `iphoneos` `swiftc -parse-as-library -O -target arm64-apple-ios17.0[-simulator]`, the plist from the template with `sed` and `plutil`, `PkgInfo`, an embedded profile when given, and `codesign` (ad hoc `-` for the Simulator) |
| `make iphone-sim` | Builds for the Simulator, creates an iPhone simulator named "hankoid Approver iPhone" once, boots it, enrolls Face ID in it, installs, and launches |
| `make sim-faceid` | Sends the Simulator a matching face, for a Face ID prompt that's showing, with `xcrun simctl spawn … notifyutil -p com.apple.BiometricKit_Sim.pearl.match`, so the demo and a script don't need the Simulator's menu |
| `make sim-smoke` | Installs and launches with `-HankoidSmoke YES`: the app creates a key, signs, verifies, round-trips an account through the Keychain, writes `smoke.json` into its data container, and exits; the target reads it through `xcrun simctl get_app_container` and fails unless every step passed |
| `make iphone-device IOS_PROFILE=…` | Builds for `iphoneos`, takes the bundle ID and entitlements from the provisioning profile, signs with the first Apple Development identity (or `IOS_SIGN_ID`), installs on the first available iPhone (or `IPHONE_DEVICE`) with `xcrun devicectl device install app`, and launches it |
| `make selftest` | `build/approver-selftest`, the same `Approver.swift` built for macOS with `-D HANKOID_SELFTEST` |
| `make check` | Builds the Simulator app, an unsigned device app, and the self-test, and lints the plists |
| `make clean` | Removes `build/` |

Variables: `BUNDLE_ID`, `IOS_PLATFORM` (`simulator` or `device`), `IOS_MIN`, `IOS_SIGN_ID`, `IOS_PROFILE`, `IPHONE_DEVICE`, `DEMO`, and `PHONE_TYPE`. Optional local additions go in `.local/local.mk`, ignored by git, as in NineSwift.
A real iPhone needs a paid Apple Developer account, an App ID for the bundle ID, the phone registered, and an iOS App Development profile, as NineSwift's README describes for the Apple TV. No extra entitlement is needed for the Secure Enclave; the Keychain uses the profile's application identifier.

### The self-test

`build/approver-selftest` is the app's own Client, Checks, JOSE, and JSON code, with a software key in a file and no UI:

```sh
approver-selftest vectors authenticator/testdata/vectors.json
approver-selftest id-token --issuer http://localhost:8080/oidc --client hankoid-approver --nonce N TOKEN
approver-selftest --state DIR enroll --issuer http://localhost:8080/oidc --label "bob's phone" --id-token-sub <sub>
approver-selftest --state DIR pending [--wait 25] [--watch TOKEN]
approver-selftest --state DIR grants [--all]
approver-selftest --state DIR end-grant <gr_id>
approver-selftest --state DIR activity [--limit N] [--cursor C]
approver-selftest --state DIR decide <ar_id> --approve --action write --duration 5m [--save-decision FILE]
approver-selftest --state DIR resend FILE
approver-selftest --state DIR foreign-key <ar_id> --approve --action write --duration 5m
```

`vectors` runs every case in the trusted-devices vectors the client can: strict decoding, hashes, thumbprints, proofs, `checkClaims` refusals, and signatures, and checks each passes or fails as labelled. `id-token` runs the app's ID token verification on a token, fetching discovery and the JWKS, and prints the `sub` and `preferred_username` it would keep. The other commands are the app's flows without the browser steps: `enroll` prints the confirm link and polls, and takes the expected user ID in place of a sign-in. With `--token FILE`, the read commands (`pending`, `grants`, `activity`) use an access token and refresh token from that file instead of proofs, exactly as the app does. `pending --wait` runs one long poll exactly as the app does and prints the items, the new `watch` token, and how long the answer took. Each prints JSON, so a Go test can read it, and exits 0 on success, 1 on a refusal, and 2 on usage errors.
Everything above the Views section is shared, so the self-test exercises the same code the phone runs, except the Secure Enclave key and the screens.

## Rationale

- **A single Swift file.** It's a reference: someone building their own authenticator should be able to read the whole thing top to bottom, and the protocol parts should be easy to find and copy. NineSwift's NineExplorer shows SwiftUI apps of this size stay readable in one file.
- **Makefiles, not an Xcode project.** A project file is unreadable in review and churns on every change. The Makefile states exactly how the bundle is put together, and runs the same way locally and in CI.
- **CryptoKit, not `SecKey` directly.** `SecureEnclave.P256.Signing.PrivateKey` takes access control and an `LAContext`, and its signatures come as raw `r‖s`, which removes the DER conversion bug the protocol warns about. `SecKey` would need hand-written DER parsing.
- **`.biometryCurrentSet`, not `.userPresence`.** A passcode fallback lets someone who watched the passcode approve on a stolen phone. Biometrics only, invalidated by enrolling new biometrics, matches "this person, on this phone". A person whose biometrics fail approves in the browser.
- **`ASWebAuthenticationSession`, not a web view.** It shows the real URL, supports passkeys, shares Safari's cookies so the confirm page sees the session the person just made, and returns the redirect only to this app. A web view can do none of that safely.
- **Signing in before enrolling, though the protocol doesn't need it.** Enrollment only needs a proof and a browser confirmation. Signing in first lets the app notice a confirmation on the wrong account, label the account correctly before it exists, and makes the confirm page's fresh sign-in already satisfied, so it's one sign-in, not two. The refresh token it keeps can only read, as described under Reading without Face ID.
- **Verifying the ID token's signature, though OIDC allows skipping it.** OIDC Core lets a client that got the ID token straight from the token endpoint over TLS rely on TLS instead. A reference client should show the full check, which is what other clients will copy, and the Simulator demo runs over plain HTTP on loopback, where there's no TLS to rely on. The cost is a small DER encoder for the RSA key, since the Security framework can't import a JWK.
- **Long polling and an in-app banner, no push.** Push needs an APNs credential that belongs to the app's publisher, so a self-hosted issuer couldn't use it without a relay; [approval-push](approval-push.md) holds that question. While the app is open, a long poll shows a new request within a second, and a banner on any screen makes sure it's noticed. A demo approver is used with the app open.
- **Access tokens for reads, the key for decisions.** A long poll every 25 seconds would mean a Face ID prompt every 25 seconds if every call needed a proof. Reading with an access token, from the same sign-in the app already does, keeps Face ID for the moments that change something. A second, non-biometric key would also work, but adds a key type to trusted-devices for what a token already does.
- **The banner only opens the request.** Deciding from a banner would mean signing a decision the person saw in one line. Every decision goes through the full screen and Face ID.
- **No universal links.** They need an association file on every issuer's domain, the same reason trusted-devices gives for not using passkeys. One private-use scheme works for every issuer.
- **A macOS self-test from the same file.** CI can't drive a phone, and a Simulator run can't press Face ID or Approve without XCUITest, which needs an Xcode project. Compiling the shared code for macOS lets a Go test run the real client against a real hankoid, and keeps everything in one file.
- **Diagnostics in the demo build.** The tampering step has to be visible on the phone, or the demo goes back to a terminal for it. Both actions only send things the server must refuse anyway.
- **iPhone only.** iPad adds layout work for no new protocol case. The Simulator covers the demo.

## Compatibility

No change to hankoid's binary or its public surfaces beyond what [native-clients](native-clients.md) and [trusted-devices](trusted-devices.md) define.
New files under `apps/approver/`. `demo/hankoid.yaml` gains the `hankoid-approver` client (from [native-clients](native-clients.md)), configured with `grant_types: [authorization_code, refresh_token]`, `offline_access`, and `resources: [hankoid-authenticators]`, and `demo/README.md` a walkthrough.
CI gains a job on a macOS runner, run when `apps/approver/`, `authenticator/`, or the demo changes: `make -C apps/approver check`, then the self-test's Go tests with Postgres from Homebrew.

## Security

Nothing new on the server: the app can do only what an authenticator can, and every check is the server's. What matters is that the app doesn't become the weak point.

- **Signing something other than what's shown:** the screen shows only the decoded request, whose hash the app computed itself; `checkClaims` refuses any challenge it can't account for; and the Face ID prompt names the decision. A compromised or buggy issuer can't get a signature over a decision the person didn't see.
- **Key theft:** the key is generated in the Secure Enclave, can't be exported, needs current biometrics for every signature, and isn't backed up or synced. A stolen phone is handled by revoking at `/account/authenticators`.
- **Simulator keys** are software keys, and the label says so. The demo uses them; real use needs a phone.
- **Issuer confusion:** each account is pinned to its discovered issuer, `aud` must be that issuer's decision URL, and every endpoint must share its origin, so one issuer can't get a decision for another. Accounts never share keys.
- **Forged sign-in:** the ID token's RS256 signature is verified against the issuer's own JWKS, on the issuer's origin, with `alg` pinned and embedded or remote keys refused, so a tampered or substituted token can't make the app enroll for a user it didn't sign in as.
- **Wrong account:** an enrollment confirmed by a different user than the one who signed in is discarded locally, and the app says where to revoke it.
- **Deep links** only open screens. The code flow's redirect is handled only by the session that started it, with `state` and PKCE.
- **Transport:** `NSAllowsLocalNetworking` allows plain HTTP only to local hosts, for the Simulator demo; issuer discovery refuses `http` for anything that isn't loopback.
- **Diagnostics** can resend a used decision or sign with an unenrolled key, both of which the server refuses; they're compiled out with `DEMO=0`.
- **Read tokens:** the app keeps one refresh token per account, in the Keychain, this device only and not synchronizable. A stolen one can read that account's pending requests, grants, and activity, can't decide, end, or enroll anything, and is stopped by removing the app's sign-in at `/account/devices`. The ID token is discarded after it's verified.

## Done criteria

- [ ] Demo: approve from an iPhone, in `demo/README.md`. It builds on the [trusted-devices](trusted-devices.md) demo with the phone in place of terminal 2: hankoid runs as in that demo, alice uses terminal 1, and bob uses hankoid Approver in the iPhone Simulator (`make -C apps/approver iphone-sim`), signing in with a passkey or a passcode from Mailpit.
  1. **Enroll:** in the app, bob taps **+**, enters `localhost:8080`, and signs in. The app creates a key and shows a code and fingerprint, then opens the confirm page, which shows the same code and fingerprint. Bob confirms. The app lists `bob's iPhone (Simulator)` under localhost:8080, and it shows on `http://localhost:8080/account/authenticators`.
  2. **Request:** in terminal 1, alice's `curl -X POST` to `demo/whoami` gets 403 `approval_required`, and she runs `hankoid approvals request http://localhost:8080/apps/whoami --action write --duration 10m --reason "Update the demo page"`.
  3. **Approve on the phone:** within a few seconds the request appears in the app. Its screen shows the resource, "Send changes", 10 minutes, alice on demo-http, and "They say: Update the demo page". Bob picks 5 minutes and taps **Approve**; the Face ID prompt says "Approve Send changes on web for 5 minutes", and `make sim-faceid` (or Features → Face ID → Matching Face) passes it. The app shows "Approved: write for 5m", terminal 1 prints `Approved by bob on bob's iPhone (Simulator): write for 5m, until …`, and alice's POST prints `method=POST user=alice grant=…`.
  4. **Pop-up and grants:** with the app on bob's Grants screen, alice makes a second request. Within a second a banner reads "alice wants Send changes on web for 10 minutes"; **Review** opens it, and bob denies it. The Grants screen lists the 5-minute grant from step 3, approved by bob on bob's iPhone (Simulator). Activity lists `approval.denied`, `grant.started`, `approval.approved`, and both requests. Bob taps **End now** on the grant, and alice's next POST is 403 `approval_required`.
  5. **Tampering fails:** in Diagnostics, **Resend last decision** shows 409 `challenge_used`. Alice makes a third request, and **Sign with an unenrolled key** on it shows 400 `invalid_proof`.
  6. **Lost phone:** bob clicks **Revoke** next to `bob's iPhone (Simulator)` on `/account/authenticators`. Alice's next POST is 403 `approval_required` again. In the app, opening alice's third request and tapping **Approve** shows "This iPhone was removed from bob's account on localhost:8080", the account is marked removed, and bob approves the same request from the browser at its approval link.
- [ ] The same walkthrough on a real iPhone, with `make iphone-device` and hankoid reachable over `https`, recorded in `apps/approver/README.md` with the steps that differ (the issuer address and the real Face ID prompt).
- [ ] Scripted: `TestApproverAppDemo` in `demo` runs the six steps headless with `approver-selftest` in place of the phone, against `HANKOID_TEST_DATABASE_URL`, with alice and bob signed in through the admin API and bob's confirmation made with the same form POST the page makes: enrollment checked against bob's user ID, the gated 403 and a request, `pending` showing the request's details, a narrowed approval reaching `demo/whoami`, `pending --wait --token` answering within one second of a request made while it waits, with the tokens from a code flow for `hankoid-approver` and no proofs on reads, `grants` and `activity` showing the grant and events and `end-grant` ending it, `resend` refused with `challenge_used` and `foreign-key` with `invalid_proof`, and after revocation `decide` exiting 1 with `authenticator_revoked` while a browser approval still works. Skipped unless `HANKOID_APPROVER_SELFTEST` names the binary; the macOS CI job sets it. Runs with `go test ./demo -run TestApproverAppDemo -v`.
- [ ] Vectors: `approver-selftest vectors` passes every client-side case in `authenticator/testdata/vectors.json`, including a wrong `request_hash`, each tampered claim refused by `checkClaims`, duplicate keys and unknown fields refused by the strict decoder, and every signature in raw `r‖s` form: `TestApproverAppVectors` in `authenticator`, skipped without `HANKOID_APPROVER_SELFTEST`.
- [ ] ID token verification: `approver-selftest id-token` accepts an ID token hankoid issued for `hankoid-approver`, and refuses the same token with a changed payload, a changed signature, its `alg` changed to `none` or `HS256`, a `kid` not in the JWKS, a wrong `iss`, `aud`, or `nonce`, an expired token, and a token signed by another key under the same `kid`; after a restart with a new `signing_key_file` and the old one as `previous_signing_key_file`, it accepts a token signed by the new key by refetching the JWKS once: `TestApproverAppIDToken` in `demo`, skipped without `HANKOID_APPROVER_SELFTEST`.
- [ ] Wrong account: `approver-selftest enroll` given a different expected user ID than the one who confirms deletes the key and exits 1: part of `TestApproverAppDemo`.
- [ ] Build: `make -C apps/approver check` builds the Simulator app, an unsigned device app, and the self-test from `Approver.swift`, with no Xcode project, and lints the plists, in the macOS CI job.
- [ ] Simulator smoke: `make -C apps/approver sim-smoke` creates a key, signs, verifies, and round-trips an account through the Keychain inside the iOS Simulator, in the macOS CI job.

## Implementation

1. `apps/approver/` with the Makefile, `Info.plist`, and the JSON, JOSE, and Keys sections of `Approver.swift`; `make check` and `make sim-smoke`.
2. The Client and Checks sections and the self-test, with `vectors` passing against `authenticator/testdata/vectors.json`.
3. Adding an issuer: discovery, the code flow through `ASWebAuthenticationSession`, ID token verification and `approver-selftest id-token`, enrollment, confirmation, and the account store.
4. The request list, the decision screen, signing after Face ID, error handling, and revocation.
5. Long polling, the new-request banner, and the Grants and Activity screens, with `pending --wait`, `grants`, `end-grant`, and `activity` in the self-test.
6. Removing an issuer, deep links, and Diagnostics.
7. `TestApproverAppDemo`, `TestApproverAppIDToken`, and `TestApproverAppVectors`, and the macOS CI job.
8. The walkthrough in `demo/README.md`, and building and running on a phone in `apps/approver/README.md`.

## Open issues

- Is this app the start of the product app, or does the product app start fresh and keep this one as a reference? The answer decides whether the single-file rule is worth keeping as it grows.
- Push notifications are on hold in [approval-push](approval-push.md). The reference app, built with its builder's own signing identity, could use its builder's own APNs key with no relay, which makes it the natural first target if push comes off hold.
- App Attest: if trusted-devices adds attestation, the app needs the App Attest entitlement and a profile that grants it, and the Simulator can't attest.
- Free provisioning: a personal team can sign for a phone for 7 days, but its profile only comes from Xcode. Is documenting that worth it, for people without a paid account?
- An Android counterpart, with a StrongBox key, would exercise the other half of trusted-devices' "Secure Enclave or StrongBox".
