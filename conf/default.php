<?php
/**
 * Default settings for the oidcprovider plugin
 */

// Path segment under the wiki's URL that the provider answers on. The issuer becomes
// <wiki URL>/<issuer_path>, e.g. https://example.com/wiki/sso
// WARNING: once apps are connected, changing this breaks every one of them.
$conf['issuer_path'] = 'sso';

// Folder for keys, registered apps and other provider data. Leave empty to choose
// automatically: next to the web root if possible, otherwise inside DokuWiki's data folder.
$conf['data_dir'] = '';

// Redis for short-lived data (sign-in codes, refresh tokens, rate limits).
// Leave the host empty to use the built-in file store instead.
$conf['redis_host']     = '';
$conf['redis_port']     = 6379;
$conf['redis_password'] = '';
$conf['redis_db']       = 0;
$conf['redis_prefix']   = 'oidcprovider:';

// Groups whose name starts with this are sent to apps in the "groups" claim (per app you can
// instead send all groups or none). Keeps internal group names private by default.
$conf['groups_claim_prefix'] = 'app_';

// Requests per minute allowed from one IP address to each provider endpoint (0 = no limit).
$conf['rate_limit'] = 60;

// Profile picture sent to apps (claim "picture", with the profile scope). Placeholders:
// {email_sha256}, {email_md5} (of the lower-cased email address), {user}. Empty = no picture.
$conf['picture_url'] = 'https://www.gravatar.com/avatar/{email_sha256}?s=256&d=mp';

// Seconds to show a "Signing you in to <app>…" page before returning to the app (0 = go straight back).
$conf['signin_delay'] = 1;

// Whether "Don't ask again" starts ticked on the approval screen.
$conf['consent_remember_default'] = 0;

// Send email addresses to apps as verified (email_verified: true)
$conf['email_verified'] = 0;
