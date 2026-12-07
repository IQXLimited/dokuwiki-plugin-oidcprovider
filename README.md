# OpenID Connect Provider for DokuWiki

Turns DokuWiki into an **OpenID Connect identity provider**, so other apps can offer
"Sign in with your wiki account". Your wiki stays the one place where users and
groups are managed; which apps someone may sign in to is controlled by their wiki groups.

> **Status: stable.** Authorization code flow with PKCE, ID tokens, UserInfo,
> refresh tokens, revocation, sign-out, rate limits, access management and sign-in metrics.

- Works with any DokuWiki auth backend that provides groups (`authplain`, `authpdo`, `authldap`, `authad`, ...).
- Sign-in always happens on the wiki's own login page.
- Authorization code flow with PKCE (S256), RS256-signed ID tokens, refresh tokens with rotation.
- Short-lived data in Redis (recommended) or a built-in file store.
- Nothing to run from a shell: keys and folders are created from the admin page.


> **Security.** In December 2026 the plugin had an AI-assisted security review (a code review, then
> live attack testing on a test copy) and all findings were fixed and re-tested. It also passes the
> OpenID Foundation conformance suite's Basic OP test plan with no failures
> ([results](docs/conformance-2026-12.md)). Please report security
> problems privately to support@iqx.co.uk rather than in a public issue.

## Requirements

- DokuWiki 2025-05-14 "Librarian" or newer (developed against 2026-07-14 "Mort")
- PHP 8.2+ with `openssl`, `json`, `mbstring` (and `redis` if you use Redis)
- One rewrite rule on your web server (see below)

## Installation

1. Install via the Extension Manager, or copy this repository into `lib/plugins/oidcprovider/`
   (the folder **must** be named `oidcprovider`).
2. Open **Admin → Single Sign-On (OpenID Connect)**. It shows a status panel and the exact
   rewrite rule for your setup.
3. Add the rewrite rule (below), then press **Generate signing key**.
4. Optionally configure Redis under **Admin → Configuration Settings → oidcprovider**.
5. When every check on the status panel is green, the provider is ready.

## The admin page

**Admin → Single Sign-On** has five tabs:

- **Overview** — health at a glance, sign-in metrics (today / 7 / 30 days, people, refusals), a
  sign-ins-per-day chart, per-app numbers, most active people and the latest activity.
- **Apps** — register and edit apps (below).
- **Access** — who is in which app group: a people × group grid with search, paging and per-column
  all/none toggles, plus a bulk tool to add or remove one group for a pasted list of usernames
  (and to create a new app group). Only groups with the app prefix (`app_` by default) are shown or
  changed — other wiki groups, and the superuser, manager and default groups, are never touched.
  With an empty prefix the tab changes nothing. Changes go through the auth backend (as the User
  Manager does) and are logged.
- **Activity** — the full sign-in log, filterable by event, app and user/IP.
- **Setup** — every status check, the endpoints, and the rewrite rule for your web server.

## Apps and who can sign in

Register each app under **Admin → Single Sign-On → Add app**:

- **Type** — *Web app* (has a server that keeps a client secret) or *Desktop or mobile app*
  (no secret; PKCE only).
- **Redirect URIs** — matched exactly. `https://` only, plus `http://` on `localhost`, `127.0.0.1`
  and `[::1]` for development. Desktop/mobile apps may use a reverse-domain scheme
  (`com.example.app:/callback`), and their `http://127.0.0.1/...` URIs match any port (RFC 8252).
- **Allowed groups** — members of any of these wiki groups can sign in. Suggested convention: a user
  group and an admin group per app (`app_myapp`, `app_myapp_admin` — *Use standard groups*
  fills these in), both allowed; the app tells them apart from the `groups` claim. **Extra users**
  allow one-off exceptions. No groups and no users means nobody; wiki admins are not let in
  automatically.
- **Sign-out return URIs** — where the app may send people after signing them out (see below).
- **Ask people to approve** (on by default for new apps) — before the first sign-in, people see what
  the app will receive (their name, username and picture, email, app groups, staying signed in), with
  the actual values, and choose *Allow* or *Cancel*. "Don't ask again" is remembered per person and app
  (`consents.json`, keyed by subject ID); they are asked again if the app later wants more scopes, or
  after an admin presses *Ask everyone again* on the app page. *Cancel* returns `error=access_denied`
  to the app; `prompt=consent` forces the screen and `prompt=none` returns `consent_required`.
  Whether "don't ask again" starts ticked is the setting `consent_remember_default` (off).

Without an approval screen, people see a short "Signing you in to <app>…" page (setting
`signin_delay`, default 1 second, 0 = straight back) so a sign-in doesn't look like a sudden jump.
It is skipped right after the approval screen and for silent sign-ins (`prompt=none`).
- **Groups sent to the app** — by default only groups starting with `app_` (setting
  `groups_claim_prefix`), so apps don't learn internal group names; or all, or none.

On saving, the app page shows the **client ID** and the app's **connection details**. A web app's **client secret is shown once** — only a hash is stored. If it's lost, issue
a new one from the app page (the old one stops working immediately, and everyone signed in to the
app has to sign in again). Apps can be disabled without losing their settings; disabling ends every
existing sign-in for good, as does **Ask everyone again** on the approval settings.

Registered apps live in `clients.json` in the data folder.

## Signing in

An app sends the browser to `<issuer>/authorize`. If the person isn't signed in to the wiki, they
are sent to the wiki's normal login page (which says which app they're signing in to) and back to
the app afterwards. People who aren't allowed to use the app see a "no access" page on the wiki;
the app never hears from them. Problems with the request itself (unknown app, unregistered
redirect URI) are shown on the wiki and never sent anywhere.

Supported: `response_type=code` with PKCE `S256`, `prompt=none`, `prompt=login`, `prompt=consent`,
`max_age`, `state`, `nonce`, and the `iss` response parameter (RFC 9207). Not supported:
request objects, implicit/hybrid flows, `response_mode` other than `query`.

`prompt=login` and an exceeded `max_age` (`max_age=0` always) ask the person "Sign in again?"
before signing them out of the wiki, so a link on another site can't end their session. The ID
token then carries `auth_time`. The wiki only knows when someone last typed their password in the
current browser session; after a "remember me" login it doesn't, and `max_age` always asks.

Requests are refused (on the wiki, not sent to the app) if a parameter is repeated or sent as an
array, or is longer than the provider accepts (for example `scope` over 1024 characters), and
`/authorize` only answers GET and POST. The sign-in endpoints ignore DokuWiki's own login
parameters (`u`, `p`) and HTTP Basic credentials: people sign in on the wiki's login form, which
can't be shown in a frame on another site during a sign-in.

PKCE is required for every app by default. A web app that can't send it (some only use PKCE when
configured to) can have **Require PKCE** turned off on its page; it must then authenticate with its
client secret at the token endpoint. Desktop and mobile apps always need PKCE, and a PKCE request
from any app is always checked.

The admin page lists recent sign-ins and refusals (`audit.log` in the data folder, rotated at 1 MB).
Errors anyone can cause without signing in (unknown app, unregistered redirect URI, failed app
authentication) are logged at most once a minute each, so junk requests can't push real history out.

## Signing out

Apps can sign people out of the wiki too (OpenID Connect RP-Initiated Logout): send the browser to
`<issuer>/logout` with `id_token_hint` (an ID token from the sign-in — expired is fine) and
`post_logout_redirect_uri` (must be one of the app's registered sign-out return URIs; `state` is
passed back). If the hint matches whoever is signed in to the wiki, they are signed out at once;
otherwise they are asked to confirm, so a link on another site can't sign people out. Apps should
also revoke their own refresh token.

## Rate limits and visitor addresses

Each sign-in endpoint accepts `rate_limit` requests per minute per IP address (default 60; 0 turns
it off); IPv6 addresses count per /64. Rate limits and the sign-in log need the wiki to see visitors' real addresses: behind
Cloudflare, set DokuWiki's `client_ip_header` to `CF_CONNECTING_IP` (only if the site is reachable
solely through Cloudflare). The status panel tells you if this is needed.

## Tokens

| | Lifetime | Notes |
|---|---|---|
| Authorization code | 60 s | single use; replaying it (even at the same moment) revokes everything issued for it. A failed exchange (wrong app, redirect URI or verifier) doesn't use it up |
| Access token | 10 min | opaque; for the UserInfo endpoint |
| ID token | 10 min | RS256 JWT with `kid`; `iss`, `sub`, `aud`, `exp`, `iat`, `nonce`, `auth_time` (when known), `at_hash` + claims by scope |
| Refresh token | 30 days | only with the `offline_access` scope; replaced on every use; reusing an old one revokes the whole sign-in. A refresh may narrow `scope` for that response; the new refresh token keeps the original scope (RFC 6749 §6) |

Claims by scope: `profile` → `name`, `preferred_username`, `picture` (setting `picture_url`; by default
Gravatar from the email address, as many wiki templates use); `email` → `email`, `email_verified` (`false`
unless the `email_verified` setting is on. Some apps only link an existing account by a verified
email. Only turn it on if people can't change their own address, or turn it on just long enough for
existing accounts to be linked: apps remember the link by `sub` afterwards. The Setup tab warns if
profiles allow email changes); `groups` → `groups` (filtered per app, see above).

`sub` is a random UUID per user, kept in `subjects.json`. It never changes for a person: renaming a
user in the User Manager keeps it, deleting a user forgets it, and creating an account forgets any
ID left over under that name. **Back up the data folder** — losing `subjects.json` would give
everyone new IDs in every app. If accounts are removed outside the wiki (LDAP/AD, editing
`users.auth.php` by hand) the wiki doesn't hear about it: a new person given the same username
inherits the old `sub` unless the account is created through the wiki.

Tokens belong to the person's `sub`, not their username: a renamed user keeps their sign-ins, and a
new account with a deleted or renamed user's name never gets them. Every code exchange, refresh and
UserInfo call re-reads the user and re-checks the app's groups. Removing someone from a group
ends the sign-ins they already have to the apps that group opens, for good (adding them back
doesn't revive them); deleting
them, or disabling the app, does the same. Refreshes return a new ID token with current claims.

Client authentication at the token and revocation endpoints: `client_secret_basic` (credentials
form-decoded per RFC 6749 §2.3.1), `client_secret_post`, or `none` for desktop/mobile apps.
Revoking a refresh token (RFC 7009) ends the whole sign-in.

## The issuer address

The provider answers at `<wiki URL>/<issuer_path>`, e.g. `https://example.com/wiki/sso`
(`issuer_path` defaults to `sso`). This address — the *issuer* — is written into every token
and into every connected app's settings.

**Changing `issuer_path` after apps are connected breaks all of them.** To protect against a
stray change, the plugin records the issuer when the first app is registered and keeps using it;
if the setting changes later, the status panel turns red and nothing changes until an admin
presses *Accept new issuer* (after which every app must be reconfigured).

The provider must live under the wiki's path, because it needs the wiki's login cookie to know
who is signed in.

## Rewrite rules

Replace `wiki/` with your wiki's path (or remove it if the wiki is at the web root) and `sso`
with your `issuer_path`. The admin page shows these pre-filled for your installation.

**Apache or OpenLiteSpeed, in the wiki folder's own `.htaccess` (recommended):**

```apache
RewriteEngine On
RewriteRule ^lib/plugins/oidcprovider/(vendor|src)/ - [F,L]
RewriteRule ^sso/(.*)$ /wiki/lib/plugins/oidcprovider/endpoint.php?route=$1 [L,QSA]
```

Put the lines after DokuWiki's own `RewriteEngine on`, before its other rules. Patterns are relative to the
wiki folder; the target is an absolute path (**leading slash** — OpenLiteSpeed doesn't resolve relative targets).

Why the wiki folder: when a folder's `.htaccess` contains rewrite rules, Apache and OpenLiteSpeed both ignore the
rewrite rules of parent folders for everything inside it. DokuWiki ships a `.htaccess`, so rules placed in the
web root `.htaccess` silently do nothing for the wiki.

**Only if the wiki folder has no `.htaccess`** — in the web root `.htaccess`:

```apache
RewriteEngine On
RewriteRule ^wiki/lib/plugins/oidcprovider/(vendor|src)/ - [F,L]
RewriteRule ^wiki/sso/(.*)$ /wiki/lib/plugins/oidcprovider/endpoint.php?route=$1 [L,QSA]
```

On OpenLiteSpeed, restart the web server after changing any `.htaccess`.

**Behind a CDN** (e.g. Cloudflare): apps' servers call the token, userinfo and JWKS endpoints
directly, so make sure bot protection doesn't challenge non-browser requests to `<wiki>/<issuer_path>/`.
If the CDN caches `lib/exe/css.php` and `js.php`, the admin page can look unstyled after a plugin
update: save **Configuration Settings** once (DokuWiki then changes the stylesheet's address), or
purge those from the CDN.

**nginx:**

```nginx
location ^~ /wiki/lib/plugins/oidcprovider/vendor/ { deny all; }
location ^~ /wiki/lib/plugins/oidcprovider/src/ { deny all; }
location ^~ /wiki/sso/ {
    rewrite ^/wiki/sso/(.*)$ /wiki/lib/plugins/oidcprovider/endpoint.php?route=$1 last;
}
```

## Data folder

Keys, registered apps and the issuer lock live in a data folder that must be writable by PHP
and should be **outside the web root**. By default the plugin creates `oidcprovider-data`
next to the web root; if it can't, it falls back to DokuWiki's data folder. The status panel
tests whether the folder can be fetched over the web (when the Setup tab is opened and when a key
is generated). If it can, **no tokens are signed** until the check passes again; then generate a
new key and issue new app secrets. Signing keys are stored under random file names, so the public
key ID isn't enough to find one. Include this folder in your backups.

## License

GPL 2 — see [LICENSE](LICENSE). © IQX Limited.
