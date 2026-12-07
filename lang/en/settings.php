<?php
/**
 * English settings strings for the oidcprovider plugin
 */

$lang['issuer_path']    = 'Issuer path: the provider answers at <i>wiki URL</i>/<i>this path</i> (e.g. <code>sso</code>). '
    . '<b>Changing this after apps are connected breaks every one of them</b> &mdash; the address is part of every '
    . 'token and every app\'s settings. The provider keeps using the old address until you accept the change on '
    . 'Admin &rarr; Single Sign-On.';
$lang['data_dir']       = 'Data folder for keys and registered apps. Must be writable by PHP and should be '
    . '<b>outside the web root</b>. Leave empty to choose automatically. Moving it needs the folder moved too.';
$lang['redis_host']     = 'Redis host for short-lived data (e.g. <code>127.0.0.1</code>). Leave empty to use the built-in file store.';
$lang['redis_port']     = 'Redis port.';
$lang['redis_password'] = 'Redis password (leave empty if none).';
$lang['redis_db']       = 'Redis database number.';
$lang['redis_prefix']   = 'Prefix for all Redis keys used by this plugin.';
$lang['groups_claim_prefix'] = 'Group prefix for the <code>groups</code> claim: by default apps only learn the user\'s '
    . 'groups starting with this (e.g. <code>app_</code>), so internal group names stay private. Each app can be set to '
    . 'receive all groups or none instead.';
$lang['rate_limit'] = 'Requests per minute allowed from one IP address to each sign-in endpoint (authorize, token, '
    . 'userinfo, revoke, logout). 0 turns rate limiting off. Needs the wiki to see visitors\' real addresses — see the '
    . 'status panel.';
$lang['picture_url'] = 'Profile picture sent to apps (the <code>picture</code> claim). Placeholders: '
    . '<code>{email_sha256}</code>, <code>{email_md5}</code> (of the person\'s email address), <code>{user}</code>. '
    . 'The default uses Gravatar, like many wiki templates do. Leave empty to send no picture.';
$lang['signin_delay'] = 'Seconds to show a short "Signing you in to …" page before returning to the app, so people see '
    . 'something happen. 0 sends them straight back. Not shown right after the approval screen, or for silent sign-ins.';
$lang['consent_remember_default'] = 'On the approval screen, tick "Don\'t ask again" by default.';
$lang['email_verified'] = 'Tell apps that email addresses are verified (email_verified). Some apps only link an existing account by email when it is. Only turn this on if the addresses on wiki accounts are trustworthy and people cannot change their own (the Setup tab checks).';
