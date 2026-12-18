# OpenID Connect for multiple users

This branch supports one OIDC provider per deployment. The existing QTS and password modes remain available separately. OIDC automatically enables multi-user workspaces and disables password sign-in and local account management. The optional token-based REST API remains separate.

## Set up the provider

Register Koffan as a confidential web client. Enable the authorization code flow with PKCE (S256), scopes `openid profile`, and query response mode. Set the exact redirect URI to `https://shopping.mafucat.com/auth/oidc/callback` or replace the origin with your own. Restrict access to the intended users at the provider. Every authorized subject can create an account. Koffan verifies the ID token and always calls the HTTPS UserInfo endpoint with the access token for profile fields. If discovery omits the endpoint, Koffan appends `/userinfo` to the issuer URL. Sign-in requires a successful response with the same subject as the ID token. For qts-oidc, allow the `profile` scope on the Koffan client. It supplies the verified QTS username as both `preferred_username` and `name`.

Koffan chooses the first usable username from `preferred_username`, `username`, email, then a stable generated handle. It uses `name` for the display name. Email can be visible to other users and is never used for account linking. Set `OIDC_REQUEST_EMAIL=true` only if you need Koffan to request the additional `email` scope and the provider allows it.

On the next sign-in, an existing generated handle is replaced if the new username is free. The matching default workspace name is updated too. Account IDs, memberships, explicitly mapped usernames and customized names are preserved.

Use the issuer exactly as advertised in discovery. The container needs HTTPS access to discovery, the token endpoint, UserInfo and signing keys, including at startup. The browser needs HTTPS access to the authorization endpoint. Keep the public host and protocol when reverse proxying, forward cookies and WebSocket upgrades, and exclude authorization callback query strings from proxy logs.

## Configure Container Station

Set these variables on the Koffan container. Replace the example issuer and client credentials. Keep secrets out of the repository.

```dotenv
OIDC_AUTH=true
OIDC_ISSUER=https://id.example.org/realms/family
OIDC_CLIENT_ID=koffan
OIDC_CLIENT_SECRET=replace-with-client-secret
OIDC_BASE_URL=https://shopping.mafucat.com
QNAP_AUTH=false
DISABLE_AUTH=false
SESSION_DURATION=7d
```

Set `OIDC_ADMIN_SUB` to the exact case-sensitive subject (`sub`) of your administrator for this client. Without it nobody has server administrator privileges in OIDC mode. Workspace owners can still share their own lists. Administrators can manage all workspaces.

## Session lifetime

Koffan checks UserInfo for every protected browser request, including offline sync and WebSocket upgrades, and before sending private WebSocket updates. This adds a provider round trip. With qts-oidc these checks validate the NAS session and count as activity. Idle WebSocket pings skip the check. Other providers may keep accepting access tokens after browser logout.

When the provider rejects the token or returns a different subject, Koffan ends that session and requires sign-in. If the provider is unavailable, Koffan blocks the operation with HTTP 503 and allows retry. Already downloaded data remains available offline. Synchronization requires a valid session.

By default, sign in again when the access token expires (normally five minutes on qts-oidc). For longer sessions, enable **Allow refresh tokens with consent** for the Koffan client in qts-oidc and set `OIDC_REFRESH=true` on Koffan. This requests `offline_access` and consent. Koffan renews tokens on demand when the provider issues a refresh token. `SESSION_DURATION` caps the local session even with renewal. Tokens live only in server memory, so upgrading or restarting Koffan requires signing in again.

## Keep existing lists

Sync pending offline edits and back up the persistent database before switching. Keep the same /data mount. Before the first OIDC login, get the actual client-specific subject values from the provider. If migrating existing Koffan accounts, set the following optional variables using your real IDs. Enter the JSON directly as the value in Container Station.

```dotenv
OIDC_ADMIN_SUB=subject-for-admin
OIDC_ACCOUNT_LINKS={"subject-for-admin":"admin","subject-for-marti":"marti.mas","subject-for-nurieta":"nurieta"}
```

Each mapping grants access to the named existing account, including all its memberships. Check each subject carefully. A mapping takes effect on first sign-in and persists in SQLite even if removed from the environment. The issuer and subject identify returning users even after a username change. Conflicting usernames are rejected. There is no automatic linking by email or name. Unmapped new accounts start with a private workspace. To share, have the other person sign in first, then add their Koffan username under Workspaces.

## Build and run on the TS-673A

```sh
git switch oidc-multi-user
docker buildx build --platform linux/amd64 --pull -t koffan:oidc --load .
docker save -o koffan-oidc.tar koffan:oidc
```

Copy the archive to the NAS and run `docker load -i koffan-oidc.tar` in its directory. Recreate the service with that image, your existing volume and port settings, and the variables above. Run one instance against the database.

Sign in from two browser profiles, verify separate lists, then share a workspace and check live updates. Test logout and reopening the app. Logout ends the Koffan session and clears the browser's offline shopping copy. The provider session remains active and can allow another sign-in without a password. To return to QTS, disable OIDC_AUTH and restore your QNAP_AUTH settings.
