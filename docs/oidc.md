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

Koffan uses OIDC at sign-in and discards provider tokens after verifying the profile. It stores a separate session in SQLite and sets a secure browser cookie. `SESSION_DURATION` sets the fixed lifetime at sign-in (default `7d`). For example, set `SESSION_DURATION=12h` for twelve hours. Changing the setting affects new sessions only.

Koffan does not poll the provider or tie sessions to access token expiry. Provider logout or revocation ends a local session only when Koffan receives a valid logout notification. Koffan checks its own session and workspace permissions for protected requests, including offline sync and WebSocket connections. Local logout ends the Koffan session.

When upgrading to back-channel logout support, sign in once again so Koffan can record the provider session ID. Later restarts preserve sessions with the same database, issuer, client ID and administrator subject. Startup still requires provider discovery. Remove `OIDC_REFRESH` and `OIDC_PROMPT_CONSENT` from the container configuration. Both are ignored. Koffan no longer requests `offline_access` or forces consent, and you can disable refresh tokens on its qts-oidc client.

## OIDC back-channel logout

In qts-oidc, edit the Koffan application and set **Back-channel logout URL** to `https://shopping.mafucat.com/auth/oidc/backchannel-logout`, replacing the origin with your own. Keep the existing callback URL. No new Koffan variables are required. Configure this before signing in because qts-oidc includes the session ID in new ID tokens when back-channel logout is enabled.

Allow the provider to POST directly to this HTTPS endpoint through the reverse proxy without a browser login or redirect. The provider library can block private and loopback IP destinations. Check DNS and reachability from the provider container. Koffan verifies the signed logout token, including issuer, audience, expiry and event, and accepts tokens issued within five minutes. Keep both clocks synchronized.

A session ID (`sid`) targets only matching sessions. A subject (`sub`) alone signs that user out across devices. A token containing both must match both. Koffan closes affected live connections and rejects subsequent requests. Previously downloaded offline data cannot be remotely erased. qts-oidc can also send signed logout notifications during expired session cleanup. Koffan honors those just like explicit sign-outs.

To test, sign in to Koffan in two independent browser profiles. Sign out of qts-oidc in one profile, then reload Workspaces in both. The first should require sign-in and the second should remain signed in. If delivery fails, check the proxy logs for a POST returning HTTP 200 without logging the token or request body.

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
