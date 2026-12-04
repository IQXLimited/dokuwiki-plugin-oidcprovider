<?php
/**
 * English language file for the oidcprovider plugin
 */

$lang['menu']  = 'Single Sign-On (OpenID Connect)';
$lang['intro'] = 'This wiki acts as an OpenID Connect provider: other apps can let people sign in with their wiki account. '
    . 'The checks below must all be green before connecting an app.';

// status panel
$lang['status']            = 'Status';
$lang['st_ok']             = 'OK';
$lang['st_warn']           = 'Check';
$lang['st_fail']           = 'Problem';
$lang['chk_php']           = 'PHP';
$lang['chk_ext']           = 'PHP extensions';
$lang['chk_datadir']       = 'Data folder';
$lang['chk_webroot']       = 'Data folder privacy';
$lang['chk_key']           = 'Signing key';
$lang['chk_storage']       = 'Short-lived data store';
$lang['chk_issuer']        = 'Issuer';
$lang['chk_endpoint']      = 'Endpoint self-test';

$lang['datadir_none']      = 'No usable data folder. Set one in Configuration Settings (data_dir) that PHP can write to.';
$lang['datadir_outside']   = 'Outside the web root.';
$lang['datadir_inside_blocked'] = 'Inside the web root, but not reachable from the web (checked). Moving it outside the web root is still recommended.';
$lang['datadir_inside_open']    = 'Inside the web root AND reachable from the web — keys and app secrets are exposed. Move it (data_dir setting) or block it in the web server immediately.';
$lang['datadir_unknown']   = 'Could not tell whether it is inside the web root.';
$lang['key_none']          = 'No signing key yet.';
$lang['key_active']        = 'Active key %s, created %s.';
$lang['key_generate']      = 'Generate signing key';
$lang['key_rotate']        = 'Rotate signing key';
$lang['key_rotate_hint']   = 'Rotating publishes a new key; the old one stays published for 24 hours so existing tokens still verify.';
$lang['key_generated']     = 'New signing key %s is now active.';
$lang['issuer_unlocked']   = '%s — not locked yet; it is locked when the first app is registered.';
$lang['issuer_locked']     = '%s — in use since %s.';
$lang['issuer_mismatch']   = 'The issuer setting was changed to %s, but connected apps use %s. The provider keeps using the old address. '
    . 'Change the setting back, or accept the new address — then every app must be reconfigured with it.';
$lang['issuer_accept']     = 'Accept new issuer';
$lang['issuer_accepted']   = 'The provider now uses %s. Reconfigure every connected app with the new address.';
$lang['endpoint_ok']       = 'Discovery document reachable at %s.';
$lang['endpoint_fail']     = 'Discovery document not reachable at %s (%s). Add the rewrite rule for your web server shown below.';
$lang['endpoint_cdn']      = 'Could not self-test: the request from this server to %s was refused before reaching the wiki (%s) — '
    . 'probably CDN bot protection. Open that address in your browser instead: you should see a JSON document. '
    . 'Apps\' servers will also call the provider, so allow them through your CDN if they get blocked.';
$lang['endpoint_wrong']    = 'Something answered at %s, but not this provider. Check the rewrite rule shown below.';

// endpoints / rewrite help
$lang['endpoints']         = 'Endpoints';
$lang['rewrite']           = 'Rewrite rule';
$lang['rewrite_intro']     = 'The provider needs one rewrite rule so its addresses work. Use the one for your web server. '
    . 'With Apache or OpenLiteSpeed, put it in the wiki folder\'s own .htaccess: if that file has rewrite rules, rules in a '
    . 'parent folder\'s .htaccess are ignored for the wiki. OpenLiteSpeed needs a restart after changes. The first line blocks '
    . 'direct access to the plugin\'s libraries.';

$lang['err_action']        = 'Action failed: %s';
