<?php
/**
 * English language file for the oidcprovider plugin
 */

$lang['menu']  = 'Single Sign-On (OpenID Connect)';

// ── page frame ──
$lang['issuer_label']      = 'Provider address';
$lang['health_ok']         = 'All checks passing';
$lang['health_problem']    = '%d problem';
$lang['health_problems']   = '%d problems';
$lang['health_warning']    = '%d warning';
$lang['health_warnings']   = '%d warnings';
$lang['tab_overview']      = 'Overview';
$lang['tab_apps']          = 'Apps';
$lang['tab_access']        = 'Access';
$lang['tab_activity']      = 'Activity';
$lang['tab_setup']         = 'Setup';
$lang['needs_attention']   = 'Needs attention';
$lang['go_setup']          = 'Open Setup';
$lang['copy']              = 'Copy';
$lang['copied']            = 'Copied';
$lang['cancel']            = 'Cancel';
$lang['optional']          = 'optional';
$lang['prev']              = 'Previous';
$lang['next']              = 'Next';
$lang['page_of']           = 'Page %d of %d';
$lang['ago_now']           = 'just now';
$lang['ago_min']           = '%d min ago';
$lang['ago_hour']          = '%d h ago';
$lang['ago_day']           = '%d d ago';

// ── overview / metrics ──
$lang['m_signins_today']   = 'Sign-ins today';
$lang['m_signins_7d']      = 'Last 7 days';
$lang['m_signins_30d']     = 'Last 30 days';
$lang['m_people_30d']      = 'People (30 days)';
$lang['m_denied_30d']      = 'Refused (30 days)';
$lang['m_chart']           = 'Sign-ins per day';
$lang['m_tip']             = '%s: %d sign-ins, %d refused';
$lang['m_legend_signins']  = 'Sign-ins';
$lang['m_legend_refused']  = 'Refused';
$lang['m_by_app']          = 'Apps, last 30 days';
$lang['m_col_signins']     = 'Sign-ins';
$lang['m_col_people']      = 'People';
$lang['m_col_refused']     = 'Refused';
$lang['m_col_last']        = 'Last sign-in';
$lang['m_top_people']      = 'Most active people, 30 days';
$lang['m_latest']          = 'Latest activity';
$lang['m_all_activity']    = 'All activity';

// ── status checks (Setup) ──
$lang['status']            = 'Status';
$lang['st_ok']             = 'OK';
$lang['st_warn']           = 'Check';
$lang['st_fail']           = 'Problem';
$lang['chk_php']           = 'PHP';
$lang['chk_ext']           = 'PHP extensions';
$lang['chk_datadir']       = 'Data folder';
$lang['chk_webroot']       = 'Data folder privacy';
$lang['chk_perms']         = 'File permissions';
$lang['chk_key']           = 'Signing key';
$lang['chk_storage']       = 'Short-lived data store';
$lang['chk_issuer']        = 'Issuer';
$lang['chk_email']        = 'Verified email';
$lang['email_fixed']      = 'Email addresses are sent as verified, and people cannot change their own.';
$lang['email_changeable'] = 'Email addresses are sent as verified, but people can change their own in their wiki profile. Someone could put another person\'s address on their account and be signed in as them in apps that link accounts by email. Add <code>profile</code> to <em>disableactions</em>, or turn off <em>email_verified</em>.';
$lang['chk_ip']            = 'Visitor addresses';
$lang['chk_endpoint']      = 'Endpoint self-test';

$lang['datadir_none']      = 'No usable data folder. Set one in Configuration Settings (data_dir) that PHP can write to.';
$lang['datadir_backup']    = 'Include this folder in backups: it holds the signing keys, the apps and everyone\'s permanent IDs.';
$lang['datadir_outside']   = 'Outside the web root.';
$lang['datadir_inside_blocked'] = 'Inside the web root, but not reachable from the web (checked). Moving it outside the web root is still recommended.';
$lang['datadir_inside_open']    = 'Inside the web root AND reachable from the web — keys and app secrets are exposed. Sign-ins are stopped until this is fixed. Move it (data_dir setting) or block it in the web server, then open this tab again, generate a new key and issue new app secrets.';
$lang['datadir_unknown']   = 'Could not tell whether it is inside the web root.';
$lang['perms_ok']          = 'Data folder and keys are private to the web server user.';
$lang['perms_open']        = 'Readable by other users on the server: %s. Set the folder to 700 and files to 600.';
$lang['key_none']          = 'No signing key yet — generate one before connecting apps.';
$lang['key_active']        = 'Active key %s, created %s.';
$lang['key_generate']      = 'Generate signing key';
$lang['key_rotate']        = 'Rotate signing key';
$lang['key_rotate_hint']   = 'The old key stays published for 24 hours so existing tokens still verify.';
$lang['key_generated']     = 'New signing key %s is now active.';
$lang['issuer_unlocked']   = '%s — not locked yet; it is locked when the first app is registered.';
$lang['issuer_locked']     = '%s — in use since %s.';
$lang['issuer_mismatch']   = 'The issuer setting was changed to %s, but connected apps use %s. The provider keeps using the old address. '
    . 'Change the setting back, or accept the new address — then every app must be reconfigured with it.';
$lang['issuer_apps']       = 'Connected apps: %s.';
$lang['issuer_accept']     = 'Accept new issuer';
$lang['issuer_accepted']   = 'The provider now uses %s. Reconfigure every connected app with the new address.';
$lang['ip_ok']             = 'Requests arrive from %s (this is you).';
$lang['ip_cdn_ok']         = 'Requests arrive through Cloudflare and the wiki sees your real address, %s.';
$lang['ip_cdn_wrong']      = 'Requests arrive through Cloudflare, but the wiki sees Cloudflare\'s address (%1$s) instead '
    . 'of yours (%2$s). The sign-in log would record Cloudflare, and rate limits would lump visitors together. Fix: '
    . 'Configuration Settings → <code>client_ip_header</code> = <code>CF_CONNECTING_IP</code> (only if the site can be '
    . 'reached solely through Cloudflare, otherwise the header could be forged).';
$lang['endpoint_ok']       = 'Discovery document reachable at %s.';
$lang['endpoint_fail']     = 'Discovery document not reachable at %s (%s). Add the rewrite rule for your web server shown below.';
$lang['endpoint_cdn']      = 'Could not self-test: the request from this server to %s was refused before reaching the wiki (%s) — '
    . 'probably CDN bot protection. Open that address in your browser instead: you should see a JSON document. '
    . 'Apps\' servers will also call the provider, so allow them through your CDN if they get blocked.';
$lang['endpoint_wrong']    = 'Something answered at %s, but not this provider. Check the rewrite rule shown below.';
$lang['endpoints']         = 'Endpoints';
$lang['rewrite']           = 'Rewrite rule';
$lang['rewrite_intro']     = 'The provider needs one rewrite rule so its addresses work. With Apache or OpenLiteSpeed, put it in the '
    . 'wiki folder\'s own .htaccess: if that file has rewrite rules, rules in a parent folder\'s .htaccess are ignored for '
    . 'the wiki. OpenLiteSpeed needs a restart after changes. The first line blocks direct access to the plugin\'s code.';
$lang['open_settings']     = 'Plugin settings';

// ── apps ──
$lang['apps_intro']        = 'Each app that signs people in with their wiki account is registered here.';
$lang['apps_none']         = 'No apps registered yet.';
$lang['apps_none_hint']    = 'Add an app to get its client ID and secret, and choose which wiki groups may sign in to it.';
$lang['app_card_stats']    = '%d sign-ins, %d people in 30 days';
$lang['app_add']           = 'Add app';
$lang['app_new_intro']     = 'Register an app to get its client ID, secret and connection details.';
$lang['app_details']       = 'App details';
$lang['app_edit']          = 'Settings';
$lang['app_create']        = 'Create app';
$lang['app_save']          = 'Save changes';
$lang['app_manage']        = 'Manage';
$lang['app_unknown']       = 'There is no app with that ID.';
$lang['back_apps']         = 'All apps';
$lang['who_nobody']        = 'Nobody';
$lang['enabled']           = 'Enabled';
$lang['disabled']          = 'Disabled';

$lang['sec_app']           = 'The app';
$lang['sec_app_hint']      = 'What it is called, and whether it can keep a secret.';
$lang['sec_urls']          = 'Addresses';
$lang['sec_urls_hint']     = 'Where the wiki may send people back to. Matched exactly.';
$lang['sec_access']        = 'Who can sign in';
$lang['sec_access_hint']   = 'Membership of any of these wiki groups lets someone in. The app can tell the groups apart to give different roles.';
$lang['f_name']            = 'Name';
$lang['f_type']            = 'Type';
$lang['type_confidential']       = 'Web app';
$lang['type_confidential_hint']  = 'Has a server that keeps a client secret — most web apps, BookStack, Cloudflare Access.';
$lang['type_confidential_short'] = 'Web app';
$lang['type_public']             = 'Desktop or mobile app';
$lang['type_public_hint']        = 'Runs on the person\'s device, so it can\'t keep a secret. Signs in with PKCE only.';
$lang['type_public_short']       = 'Desktop/mobile';
$lang['f_redirects']       = 'Redirect URIs';
$lang['f_redirects_hint']  = 'One per line, including any trailing slash. https:// only; http:// is allowed for localhost, 127.0.0.1 and [::1]. '
    . 'Desktop/mobile apps may use a reverse-domain scheme (com.example.app:/callback), and their http://127.0.0.1/… URIs match any port.';
$lang['f_logout_uris']     = 'Sign-out return URIs';
$lang['f_logout_uris_hint'] = 'Where the app may send people after signing them out of the wiki too. One per line, matched exactly.';
$lang['f_groups']          = 'Allowed groups';
$lang['f_groups_hint']     = 'Comma-separated. Usual pattern: %1$sname for users and %1$sname_admin for admins — both listed here, '
    . 'and the app reads the groups claim to tell them apart. Manage who is in them on the Access tab.';
$lang['f_groups_suggest']  = 'Use standard groups';
$lang['f_groups_existing'] = 'Groups in use:';
$lang['f_users']           = 'Extra users';
$lang['f_users_hint']      = 'Usernames let in regardless of groups, for one-off exceptions. Wiki admins are not let in automatically.';
$lang['f_claim']           = 'Groups sent to the app';
$lang['f_claim_hint']      = 'Only sent when the app asks for the groups scope.';
$lang['claim_prefix']      = 'Only groups starting with "%s" (recommended)';
$lang['claim_all']         = 'All of the person\'s groups';
$lang['claim_none']        = 'None';

$lang['settings_box']       = 'Connection details';
$lang['settings_box_intro'] = 'Everything needed to connect this app. The endpoints can also be read from the discovery URL.';
$lang['client_secret']      = 'Client secret';
$lang['secret_once']        = 'Copy the client secret now — it is not stored and won\'t be shown again. If it is lost, issue a new one.';
$lang['secret_hidden']      = '(shown once when issued — use "New secret" below if it was lost)';
$lang['secret_none']        = 'none (desktop/mobile app, signs in with PKCE)';
$lang['secret_new']         = 'New secret';
$lang['secret_confirm']     = 'Yes, replace the secret — the current one stops working immediately, and everyone signed in to the app must sign in again';
$lang['secret_created']     = 'Current secret issued %s.';
$lang['secret_regenerated'] = 'New client secret issued. Update the app with it. Everyone signed in to the app will need to sign in again.';
$lang['app_enable']         = 'Enable';
$lang['app_disable']        = 'Disable';
$lang['app_enable_hint']    = 'Let people sign in to this app again.';
$lang['app_disable_hint']   = 'Stop all sign-ins and end every existing session for good (enabling it again won\'t bring them back), keeping the settings.';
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
$lang['warn_empty_group']   = 'Nobody is in the group "%1$s" yet — add people on the <a href="%2$s">Access tab</a>.';
$lang['warn_no_user']       = 'There is no wiki user "%s".';

$lang['err_name']           = 'Give the app a name (up to 80 characters).';
$lang['err_name_taken']     = 'There already is an app called "%s".';
$lang['err_redirect_none']  = 'Add at least one redirect URI.';
$lang['redirect_invalid']   = '%s is not a valid redirect URI.';
$lang['redirect_fragment']  = '%s: redirect URIs can\'t contain a # fragment.';
$lang['redirect_http']      = '%s: use https:// (plain http:// is only allowed for localhost, 127.0.0.1 and [::1]).';
$lang['redirect_scheme']    = '%s: only https:// URIs are allowed for web apps (desktop/mobile apps may also use a '
    . 'reverse-domain scheme such as com.example.app:/callback).';

// ── access ──
$lang['access_intro']       = 'Who is in which app group. Only groups starting with %s are shown and changed here — '
    . 'other wiki groups are never touched. Changes are saved to the wiki\'s user database and logged.';
$lang['access_cannot_list'] = 'The wiki\'s user backend can\'t list users, so access must be managed where users are kept.';
$lang['access_readonly']    = 'The wiki\'s user backend doesn\'t allow changing groups from here (read only).';
$lang['access_search']      = 'Search name, username or email';
$lang['access_scope']       = 'Show';
$lang['scope_all']          = 'Everyone';
$lang['scope_with']         = 'With access';
$lang['scope_without']      = 'Without access';
$lang['access_filter']      = 'Filter';
$lang['access_count']       = '%d people';
$lang['access_person']      = 'Person';
$lang['access_unused']      = 'not used by an app';
$lang['access_toggle']      = 'all / none';
$lang['access_unchanged']   = 'No unsaved changes';
$lang['access_changes']     = '%d unsaved changes';
$lang['access_save']        = 'Save changes';
$lang['access_saved']       = 'Access updated for %d people.';
$lang['access_nochange']    = 'Nothing changed.';
$lang['access_no_groups']   = 'No app groups yet.';
$lang['access_no_groups_hint'] = 'Name groups such as %1$smyapp in an app\'s allowed groups, or create one with the bulk tool above.';
$lang['access_no_prefix']   = 'The Access tab only manages groups that start with the app-group prefix (setting groups_claim_prefix), and that setting is empty. Set it (for example to app_) to manage access here.';
$lang['access_none_found']  = 'Nobody matches.';
$lang['access_none_with']   = 'Nobody has access yet.';
$lang['access_none_with_hint'] = 'Search for someone above to give them access, or use the bulk tool.';
$lang['access_for']         = 'App';
$lang['access_all_apps']    = 'All apps';
$lang['access_other']       = 'Not used by an app';
$lang['access_base']        = 'users';
$lang['access_searching_all'] = 'searching everyone';
$lang['access_clear']       = 'clear';
$lang['bulk_title']         = 'Bulk add or remove';
$lang['bulk_summary']       = 'paste a list of usernames';
$lang['bulk_users']         = 'Usernames';
$lang['bulk_users_hint']    = 'One per line, or separated by commas or spaces.';
$lang['bulk_group']         = 'Group';
$lang['bulk_new_group']     = 'New group…';
$lang['bulk_add']           = 'Add to group';
$lang['bulk_remove']        = 'Remove from group';
$lang['bulk_bad_group']     = '"%1$s" can\'t be managed here: app groups must start with "%2$s" and use only letters, digits, _ . -';
$lang['bulk_no_users']      = 'Enter at least one username.';
$lang['bulk_added']         = 'Added %1$d people to %2$s.';
$lang['bulk_removed']       = 'Removed %1$d people from %2$s.';
$lang['bulk_already']       = '%d were already in it.';
$lang['bulk_notin']         = '%d weren\'t in it.';
$lang['bulk_unknown']       = 'No such users: %s';

// ── activity ──
$lang['audit_none']         = 'No activity yet.';
$lang['audit_time']         = 'Time';
$lang['audit_event']        = 'Event';
$lang['audit_user']         = 'User';
$lang['audit_app']          = 'App';
$lang['audit_ip']           = 'IP';
$lang['audit_detail']       = 'Detail';
$lang['ev_all']             = 'All events';
$lang['ev_signin']          = 'Signed in';
$lang['ev_denied']          = 'Refused';
$lang['ev_signout']         = 'Signed out';
$lang['ev_access']          = 'Access changed';
$lang['ev_error']           = 'Error';
$lang['all_apps']           = 'All apps';
$lang['activity_search']    = 'User, IP or detail';
$lang['activity_count']     = '%d events';

// ── sign-in pages (authorization endpoint) ──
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
$lang['authz_method']           = 'Sign-in requests must use GET or POST.';
$lang['authz_repeated']         = 'The app that sent you here gave a sign-in setting twice, so the sign-in was stopped. '
    . 'Please let the app\'s owner know.';
$lang['authz_too_long']         = 'The app that sent you here sent a sign-in request that is far too long, so it was '
    . 'stopped. Please let the app\'s owner know.';
$lang['reauth_title']           = 'Sign in again?';
$lang['reauth_intro']           = '%1$s asks you to sign in to %2$s again before continuing. You are signed in as %3$s; '
    . 'continuing signs you out and shows the login page.';
$lang['reauth_continue']        = 'Sign in again';
$lang['reauth_cancel']          = 'Cancel';

// ── sign-out pages ──
$lang['logout_confirm_title']   = 'Sign out?';
$lang['logout_confirm_app']     = '%1$s asked to sign you out. Sign out of %2$s too?';
$lang['logout_confirm']         = 'Sign out of %s?';
$lang['logout_button']          = 'Sign out';
$lang['logout_stay']            = 'Stay signed in';
$lang['logout_done_title']      = 'Signed out';
$lang['logout_done']            = 'You are signed out of %s.';
$lang['logout_unregistered']    = 'The app asked to send you back to an address that isn\'t registered for it, so you '
    . 'stayed here.';
$lang['logout_bad_title']       = 'Sign-out request not valid';
$lang['logout_mismatch']        = 'The sign-out request is inconsistent (client_id doesn\'t match the ID token).';

// ── errors ──
$lang['err_server']             = 'Something went wrong';
$lang['err_server_text']        = 'The sign-in could not be completed because of a problem on the wiki. Please try again in '
    . 'a moment; if it keeps happening, tell a wiki administrator.';
$lang['err_rate_title']         = 'Too many requests';
$lang['err_rate_text']          = 'Too many sign-in requests from your network. Please wait a minute and try again.';
$lang['err_action']             = 'Action failed: %s';

// ── approval screen ──
$lang['f_consent']              = 'Ask people to approve before they first sign in';
$lang['f_pkce']        = 'Require PKCE';
$lang['f_pkce_hint']   = 'Recommended. Turn off only for a web app that can\'t send PKCE; it must then sign in with its secret. Desktop and mobile apps always need PKCE.';
$lang['f_consent_hint']         = 'Shows what the app will receive (name, email, groups…) with Allow / Cancel. People can tick '
    . '"don\'t ask again"; they are asked again if the app later wants more.';
$lang['asks_approval']          = 'Asks for approval';
$lang['people_title']    = 'People and their IDs';
$lang['people_intro']    = 'Each person\'s permanent ID (the "sub" claim). If the app already has its own accounts, it can pair them up with these, usually in its own user settings. The IDs never change, even if a username does.';
$lang['people_none']     = 'Nobody can sign in to this app yet. Give people its groups on the Access tab first.';
$lang['people_csv']      = 'As CSV';
$lang['col_user']        = 'Username';
$lang['col_name']        = 'Name';
$lang['col_email']       = 'Email';
$lang['col_sub']         = 'ID (sub)';
$lang['consents_title']         = 'Saved approvals';
$lang['consents_count']         = '%d people have approved this app and won\'t be asked again.';
$lang['consents_forget']        = 'Ask everyone again';
$lang['consents_forgotten']     = 'Saved approvals cleared and existing sessions ended: everyone will be asked again when they next sign in.';
$lang['consent_title']          = 'Sign in to %s';
$lang['consent_intro']          = '%s would like to:';
$lang['consent_openid']         = 'Know who you are';
$lang['consent_openid_hint']    = 'Your wiki account (%s) — never your password';
$lang['consent_profile']        = 'See your name and username';
$lang['consent_profile_pic']    = 'See your name, username and profile picture';
$lang['consent_email']          = 'See your email address';
$lang['consent_groups']         = 'See your app groups';
$lang['consent_groups_none']    = 'none right now';
$lang['consent_offline']        = 'Keep you signed in';
$lang['consent_offline_hint']   = 'Until you sign out of the app, or lose access';
$lang['consent_remember']       = 'Don\'t ask again for %s';
$lang['consent_allow']          = 'Allow';
$lang['consent_deny']           = 'Cancel';
$lang['consent_signed_in_as']   = 'Signed in to %2$s as %1$s.';
$lang['consent_not_you']        = 'Not you?';

// ── signing-in screen ──
$lang['signing_in_title']       = 'Signing in to %s';
$lang['signing_in_as']          = 'Signing you in as %1$s with your %2$s account…';
$lang['signing_continue']       = 'Continue';

// ── for script.js ──
$lang['js']['copied']           = 'Copied';
$lang['js']['unsaved']          = 'You have unsaved access changes.';
