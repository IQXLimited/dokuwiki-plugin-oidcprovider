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
 * @license GPL 2 (https://www.gnu.org/licenses/gpl-2.0.html)
 */
class action_plugin_oidcprovider extends ActionPlugin
{
    /** @inheritdoc */
    public function register(EventHandler $controller)
    {
        $controller->register_hook('DOKUWIKI_STARTED', 'AFTER', $this, 'handleStarted');
    }

    /**
     * Runs on every wiki page request, after login processing and before the page is built.
     */
    public function handleStarted(Event $event): void
    {
        global $INPUT, $ACT;

        $id = $_SESSION[DOKU_COOKIE][Authorize::SESSION_KEY] ?? null;
        if (!is_string($id) || $id === '') return;

        /** @var helper_plugin_oidcprovider $helper */
        $helper = plugin_load('helper', 'oidcprovider');

        // signed in (just now, or already): finish the sign-in at the provider
        if ($INPUT->server->str('REMOTE_USER') !== '') {
            send_redirect($helper->getEndpoint('authorize') . '?resume=' . rawurlencode($id));
        }

        try {
            $pending = $helper->getShortStore()->get('pending', $id);
        } catch (Throwable $e) {
            $pending = null;
        }

        // still on the login page (first view, or a failed attempt): say what this login is for
        if ($pending !== null && is_string($ACT) && $ACT === 'login') {
            $client = $helper->getClientStore()->get((string)($pending['client_id'] ?? ''));
            if ($client) msg(sprintf($this->getLang('login_for_app'), hsc($client['name'])), 0);
            return;
        }

        // the request expired, or the person went somewhere else instead of logging in: forget it
        unset($_SESSION[DOKU_COOKIE][Authorize::SESSION_KEY]);
        if ($pending !== null) $helper->getShortStore()->delete('pending', $id);
    }
}
