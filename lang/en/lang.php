<?php
/**
 * English language file for the oidcprovider plugin
 */

$lang['menu']  = 'Single Sign-On (OpenID Connect)';
$lang['intro'] = 'This wiki acts as an OpenID Connect provider: other apps can let people sign in with their wiki account. '
    . 'The checks below must all be green before connecting an app. Who may sign in to an app is decided by wiki groups.';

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

$lang['issuer_apps']       = 'Connected apps: %s.';

// apps
$lang['apps']              = 'Apps';
$lang['apps_none']         = 'No apps registered yet.';
$lang['app_add']           = 'Add app';
$lang['app_details']       = 'App details';
$lang['app_edit']          = 'Settings';
$lang['app_create']        = 'Create app';
$lang['app_save']          = 'Save';
$lang['app_manage']        = 'Manage';
$lang['app_unknown']       = 'There is no app with that ID.';
$lang['back']              = 'Single Sign-On overview';
$lang['who']               = 'Who can sign in';
$lang['who_groups']        = 'Groups:';
$lang['who_users']         = 'Users:';
$lang['who_nobody']        = 'Nobody';
$lang['state']             = 'State';
$lang['enabled']           = 'Enabled';
$lang['disabled']          = 'Disabled';

$lang['f_name']            = 'Name';
$lang['f_type']            = 'Type';
$lang['type_confidential']       = 'Web app';
$lang['type_confidential_hint']  = 'runs on a server that can keep a secret (most web apps, BookStack, Cloudflare Access).';
$lang['type_confidential_short'] = 'Web app';
$lang['type_public']             = 'Desktop or mobile app';
$lang['type_public_hint']        = 'runs on the user\'s device, so it can\'t keep a secret; signs in with PKCE only.';
$lang['type_public_short']       = 'Desktop/mobile';
$lang['f_redirects']       = 'Redirect URIs';
$lang['f_redirects_hint']  = 'One per line, matched exactly (including any trailing slash). https:// only; http:// is allowed for '
    . 'localhost, 127.0.0.1 and [::1]. Desktop/mobile apps may use a reverse-domain scheme (com.example.app:/callback), and their '
    . 'http://127.0.0.1/... URIs match any port.';
$lang['f_groups']          = 'Allowed groups';
$lang['f_groups_hint']     = 'Members of any of these wiki groups can sign in. Convention: one group per app, e.g. app_clipsync. '
    . 'Add or remove people in the User Manager.';
$lang['f_groups_existing'] = 'Groups in use:';
$lang['f_users']           = 'Extra users';
$lang['f_users_hint']      = 'Usernames allowed in addition to the groups, for one-off exceptions. Wiki admins are not let in '
    . 'automatically.';
$lang['f_claim']           = 'Groups sent to the app';
$lang['claim_prefix']      = 'Only groups starting with "%s" (recommended)';
$lang['claim_all']         = 'All of the user\'s groups';
$lang['claim_none']        = 'None';

$lang['settings_box']       = 'Settings for the app';
$lang['settings_box_intro'] = 'Give these to whoever configures the app. Apps should read the endpoints from the discovery URL.';
$lang['client_secret']      = 'Client secret';
$lang['secret_once']        = 'Copy the client secret now — it is not stored and won\'t be shown again. If it is lost, issue a new one.';
$lang['secret_hidden']      = '(shown once when issued — use "New secret" below if it was lost)';
$lang['secret_none']        = 'none (desktop/mobile app, signs in with PKCE)';
$lang['secret_new']         = 'New secret';
$lang['secret_confirm']     = 'Yes, replace the secret — the current one stops working immediately';
$lang['secret_created']     = 'Current secret issued %s.';
$lang['secret_regenerated'] = 'New client secret issued. Update the app with it.';
$lang['app_enable']         = 'Enable';
$lang['app_disable']        = 'Disable';
$lang['app_enable_hint']    = 'Let people sign in to this app again.';
$lang['app_disable_hint']   = 'Stop all sign-ins to this app, keeping its settings.';
$lang['app_is_disabled']    = 'This app is disabled: nobody can sign in to it.';
$lang['app_delete']         = 'Delete app';
$lang['delete_confirm']     = 'Yes, delete this app — it can\'t be undone, and the app will stop working';

$lang['app_created']        = 'App "%s" created.';
$lang['app_saved']          = 'App "%s" saved.';
$lang['app_enabled']        = 'App enabled.';
$lang['app_disabled']       = 'App disabled.';
$lang['app_deleted']        = 'App "%s" deleted.';
$lang['confirm_needed']     = 'Tick the confirmation box first.';

$lang['warn_nobody']        = 'Nobody can sign in to this app yet: add an allowed group or user.';
$lang['warn_empty_group']   = 'Nobody is in the group "%s" yet — add people to it in the User Manager.';
$lang['warn_no_user']       = 'There is no wiki user "%s".';

$lang['err_name']           = 'Give the app a name (up to 80 characters).';
$lang['err_name_taken']     = 'There already is an app called "%s".';
$lang['err_redirect_none']  = 'Add at least one redirect URI.';
$lang['redirect_invalid']   = '%s is not a valid redirect URI.';
$lang['redirect_fragment']  = '%s: redirect URIs can\'t contain a # fragment.';
$lang['redirect_http']      = '%s: use https:// (plain http:// is only allowed for localhost, 127.0.0.1 and [::1]).';
$lang['redirect_scheme']    = '%s: only https:// URIs are allowed for web apps (desktop/mobile apps may also use a '
    . 'reverse-domain scheme such as com.example.app:/callback).';


// sign-in (authorization endpoint)
$lang['login_for_app']          = 'Sign in to continue to <b>%s</b>.';
$lang['authz_back_to_wiki']     = 'Go to the wiki';
$lang['authz_bad_request_title'] = 'Sign-in request not valid';
$lang['authz_unknown_client']   = 'The app that sent you here isn\'t registered with this wiki. Please let the app\'s owner know.';
$lang['authz_bad_redirect']     = 'The app that sent you here asked to return to an address that isn\'t registered for it, '
    . 'so the sign-in was stopped. Please let the app\'s owner know.';
$lang['authz_disabled_title']   = 'App disabled';
$lang['authz_disabled']         = 'Signing in to %s is currently switched off.';
$lang['authz_expired_title']    = 'Sign-in expired';
$lang['authz_expired']          = 'This sign-in took too long or was already used. Go back to the app and start again.';
$lang['authz_denied_title']     = 'No access';
$lang['authz_denied']           = 'You don\'t have access to %s with the wiki account %s. If you think you should, '
    . 'ask a wiki administrator.';
$lang['authz_no_user']          = 'Your wiki account could not be found.';

// audit log
$lang['audit']                  = 'Recent sign-ins';
$lang['audit_none']             = 'No sign-ins yet.';
$lang['audit_time']             = 'Time';
$lang['audit_event']            = 'Result';
$lang['audit_user']             = 'User';
$lang['audit_app']              = 'App';
$lang['audit_ip']               = 'IP';
$lang['audit_detail']           = 'Detail';
$lang['ev_signin']              = 'Signed in';
$lang['ev_denied']              = 'Refused';
$lang['ev_error']               = 'Error';

$lang['err_action']             = 'Action failed: %s';
