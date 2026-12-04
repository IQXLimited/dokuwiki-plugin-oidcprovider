<?php

use dokuwiki\Extension\ActionPlugin;
use dokuwiki\Extension\Event;
use dokuwiki\Extension\EventHandler;
use dokuwiki\plugin\oidcprovider\src\Authorize;

/**
 * OpenID Connect Provider — login hand-off
 *
 * When an app sends someone who isn't signed in to the wiki, the authorization endpoint parks the
 * request and sends them to the wiki's own login page. This hook notices when they are signed in
 * and sends them back to the authorization endpoint to finish, and on the login page says which
 * app they are signing in to.
 *
 * Also keeps the permanent subject IDs in step when users are renamed or deleted.
 *
 * @license GPL 2 (https://www.gnu.org/licenses/gpl-2.0.html)
 */
class action_plugin_oidcprovider extends ActionPlugin
{
    /** @inheritdoc */
    public function register(EventHandler $controller)
    {
        $controller->register_hook('DOKUWIKI_STARTED', 'AFTER', $this, 'handleStarted');
        $controller->register_hook('AUTH_USER_CHANGE', 'AFTER', $this, 'handleUserChange');
    }

    /**
     * Keep subject IDs in step with the user database: a renamed user keeps theirs, a deleted
     * user's is forgotten (so a new account with the same name doesn't inherit it).
     */
    public function handleUserChange(Event $event): void
    {
        if (empty($event->data['modification_result'])) return;
        /** @var helper_plugin_oidcprovider $helper */
        $helper = plugin_load('helper', 'oidcprovider');
        if ($helper->getDataDir() === null) return;
        try {
            $params = $event->data['params'];
            if ($event->data['type'] === 'modify' && isset($params[1]['user']) && $params[1]['user'] !== '') {
                $helper->getSubjectStore()->rename((string)$params[0], (string)$params[1]['user']);
            } elseif ($event->data['type'] === 'delete') {
                $helper->getSubjectStore()->forget(array_map('strval', (array)$params[0]));
            }
        } catch (Throwable $e) {
            \dokuwiki\Logger::error('oidcprovider: updating subject IDs: ' . $e->getMessage());
        }
    }

    /**
     * Runs on every wiki page request, after login processing and before the page is built.
     *
     * A parked sign-in is kept until it expires (10 minutes) rather than dropped the moment a
     * non-login page is seen: a bot check (e.g. Cloudflare's challenge page), a template or another
     * plugin can load a wiki page in between, and dropping it then left people on the wiki's start
     * page after logging in instead of being sent back to the app.
     */
    public function handleStarted(Event $event): void
    {
        global $INPUT, $ACT;

        $id = $_SESSION[DOKU_COOKIE][Authorize::SESSION_KEY] ?? null;
        if (!is_string($id) || $id === '') return;

        /** @var helper_plugin_oidcprovider $helper */
        $helper = plugin_load('helper', 'oidcprovider');
        try {
            $pending = $helper->getShortStore()->get('pending', $id);
        } catch (Throwable $e) {
            $pending = null;
        }

        // expired (or the store is unavailable): forget it, carry on as a normal page
        if ($pending === null) {
            unset($_SESSION[DOKU_COOKIE][Authorize::SESSION_KEY]);
            return;
        }

        // signed in (just now, or already): finish the sign-in at the provider
        if ($INPUT->server->str('REMOTE_USER') !== '') {
            send_redirect($helper->getEndpoint('authorize') . '?resume=' . rawurlencode($id));
        }

        // on the login page: say what this login is for
        if (is_string($ACT) && $ACT === 'login') {
            $client = $helper->getClientStore()->get((string)($pending['client_id'] ?? ''));
            if ($client) msg(sprintf($this->getLang('login_for_app'), hsc($client['name'])), 0);
        }
    }
}
