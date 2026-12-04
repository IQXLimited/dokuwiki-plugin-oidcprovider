# OpenID Connect Provider for DokuWiki

Turns DokuWiki into an **OpenID Connect identity provider**, so other apps can offer
"Sign in with your wiki account". Your wiki stays the one place where users and
groups are managed; which apps someone may sign in to is controlled by their wiki groups.

> **Status: feature-complete, in testing.** Authorization code flow with PKCE, ID tokens, UserInfo,
> refresh tokens and revocation all work. Hardening (rate limits) and logout are still to come.

- Works with any DokuWiki auth backend that provides groups (`authplain`, `authpdo`, `authldap`, `authad`, ...).
- Sign-in always happens on the wiki's own login page.
- Authorization code flow with PKCE (S256), RS256-signed ID tokens, refresh tokens with rotation.
- Short-lived data in Redis (recommended) or a built-in file store.
- Nothing to run from a shell: keys and folders are created from the admin page.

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

## Apps and who can sign in

Register each app under **Admin → Single Sign-On → Add app**:

- **Type** — *Web app* (has a server that keeps a client secret) or *Desktop or mobile app*
  (no secret; PKCE only).
- **Redirect URIs** — matched exactly. `https://` only, plus `http://` on `localhost`, `127.0.0.1`
  and `[::1]` for development. Desktop/mobile apps may use a reverse-domain scheme
  (`com.example.app:/callback`), and their `http://127.0.0.1/...` URIs match any port (RFC 8252).
- **Allowed groups** — members of any of these wiki groups can sign in. Suggested convention: one group
  per app (`app_clipsync`, `app_bookstack`), managed in the User Manager. **Extra users** allow one-off
  exceptions. No groups and no users means nobody; wiki admins are not let in automatically.
- **Groups sent to the app** — by default only groups starting with `app_` (setting
  `groups_claim_prefix`), so apps don't learn internal group names; or all, or none.

On saving, the app page shows the **client ID** and a block of settings to hand to the app's
developer. A web app's **client secret is shown once** — only a hash is stored. If it's lost, issue
a new one from the app page (the old one stops working immediately). Apps can be disabled without
losing their settings.

Registered apps live in `clients.json` in the data folder.

## Signing in

An app sends the browser to `<issuer>/authorize`. If the person isn't signed in to the wiki, they
are sent to the wiki's normal login page (which says which app they're signing in to) and back to
the app afterwards. People who aren't allowed to use the app see a "no access" page on the wiki;
the app never hears from them. Problems with the request itself (unknown app, unregistered
redirect URI) are shown on the wiki and never sent anywhere.

Supported: `response_type=code` with PKCE `S256` (required for every app), `prompt=none` and
`prompt=login`, `state`, `nonce`, and the `iss` response parameter (RFC 9207). Not supported:
request objects, implicit/hybrid flows, `response_mode` other than `query`.

The admin page lists recent sign-ins and refusals (`audit.log` in the data folder, rotated at 1 MB).

## Tokens

| | Lifetime | Notes |
|---|---|---|
| Authorization code | 60 s | single use; replaying it revokes everything issued for it |
| Access token | 10 min | opaque; for the UserInfo endpoint |
| ID token | 10 min | RS256 JWT with `kid`; `iss`, `sub`, `aud`, `exp`, `iat`, `nonce`, `auth_time` (when known), `at_hash` + claims by scope |
| Refresh token | 30 days | only with the `offline_access` scope; replaced on every use; reusing an old one revokes the whole sign-in |

Claims by scope: `profile` → `name`, `preferred_username`; `email` → `email`, `email_verified` (always
`false` — the wiki doesn't verify addresses); `groups` → `groups` (filtered per app, see above).

`sub` is a random UUID per user, kept in `subjects.json`. It never changes for a person: renaming a
user in the User Manager keeps it, deleting a user forgets it. **Back up the data folder** — losing
`subjects.json` would give everyone new IDs in every app.

Every code exchange, refresh and UserInfo call re-reads the user from the wiki and re-checks the
app's groups, so removing someone from a group (or deleting them) locks them out of the app at its
next refresh. Refreshes return a new ID token with current claims.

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
tests whether the folder can be fetched over the web and turns red if it can.
Include this folder in your backups.

## License

GPL 2 — see [LICENSE](LICENSE). © IQX Limited.
