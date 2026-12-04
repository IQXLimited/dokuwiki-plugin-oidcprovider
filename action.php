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
        $controller->register_hook('FORM_LOGIN_OUTPUT', 'BEFORE', $this, 'handleLoginForm');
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
     * The sign-in an app is waiting on in this browser session, if it hasn't expired.
     *
     * @return string|null its ID
     */
    protected function pendingId(): ?string
    {
        $id = $_SESSION[DOKU_COOKIE][Authorize::SESSION_KEY] ?? null;
        if (!is_string($id) || $id === '') return null;

        /** @var helper_plugin_oidcprovider $helper */
        $helper = plugin_load('helper', 'oidcprovider');
        try {
            $pending = $helper->getShortStore()->get('pending', $id);
        } catch (Throwable $e) {
            $pending = null;
        }
        if ($pending === null) {
            unset($_SESSION[DOKU_COOKIE][Authorize::SESSION_KEY]);
            return null;
        }
        return $id;
    }

    /**
     * Mark the login form with the sign-in it is for, so only a login made on it goes back to the app.
     */
    public function handleLoginForm(Event $event): void
    {
        $id = $this->forThisSignIn();
        if ($id !== null) $event->data->setHiddenField(Authorize::LOGIN_FIELD, $id);
    }

    /**
     * The pending sign-in's ID if this request is the login page it sent the browser to (by the
     * ID in the address), or a login form marked for it (by the hidden field); null otherwise.
     * A login page opened any other way is an ordinary wiki login.
     */
    protected function forThisSignIn(): ?string
    {
        global $INPUT;
        $id = $this->pendingId();
        if ($id === null) return null;
        $given = $INPUT->post->has(Authorize::LOGIN_FIELD)
            ? $INPUT->post->str(Authorize::LOGIN_FIELD) : $INPUT->get->str(Authorize::LOGIN_FIELD);
        return $given !== '' && hash_equals($id, $given) ? $id : null;
    }

    /**
     * Runs on every wiki page request, after login processing and before the page is built.
     *
     * Someone an app sent here to log in goes back to the app once they've logged in on the login
     * form marked for that sign-in. Other page views in between don't cancel it (a bot check such
     * as Cloudflare's challenge, the template or another plugin can load pages in between); it
     * simply expires after a few minutes. Logging in any other way, or later on an unmarked form,
     * never sends anyone to an app: only the login page the sign-in sent them to is marked.
     */
    public function handleStarted(Event $event): void
    {
        global $INPUT, $ACT;

        $id = $this->pendingId();
        if ($id === null) return;

        /** @var helper_plugin_oidcprovider $helper */
        $helper = plugin_load('helper', 'oidcprovider');

        if ($INPUT->server->str('REMOTE_USER') !== '') {
            // logged in on the marked form: finish the sign-in at the provider
            if (hash_equals($id, $INPUT->post->str(Authorize::LOGIN_FIELD))) {
                send_redirect($helper->getEndpoint('authorize') . '?resume=' . rawurlencode($id));
            }
            // logged in some other way: this sign-in isn't what they're doing, drop it
            unset($_SESSION[DOKU_COOKIE][Authorize::SESSION_KEY]);
            $helper->getShortStore()->delete('pending', $id);
            return;
        }

        // on the login page it sent them to: say what this login is for
        if (is_string($ACT) && $ACT === 'login' && $this->forThisSignIn() !== null) {
            $pending = $helper->getShortStore()->get('pending', $id);
            $client = $helper->getClientStore()->get((string)($pending['client_id'] ?? ''));
            if ($client) msg(sprintf($this->getLang('login_for_app'), hsc($client['name'])), 0);
        }
    }
}
