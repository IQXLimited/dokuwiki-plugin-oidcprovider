<?php

namespace dokuwiki\plugin\oidcprovider\src;

use dokuwiki\Input\Input;

/**
 * Sign-out endpoint (OpenID Connect RP-Initiated Logout 1.0): <issuer>/logout
 *
 * An app sends the browser here when someone signs out of it, so they are signed out of the wiki
 * too (otherwise "Sign in" would let them straight back in).
 *
 * - id_token_hint (an ID token this provider issued, expired or not) identifies the app and the
 *   person. If it matches whoever is signed in to the wiki, they are signed out at once;
 *   otherwise they are asked to confirm, so a link on another site can't sign people out.
 * - post_logout_redirect_uri is only followed if it is registered for the app (exact match);
 *   state is passed back. Without one, a "signed out" page is shown.
 *
 * @license GPL 2 (https://www.gnu.org/licenses/gpl-2.0.html)
 */
class Logout
{
    public const SESSION_KEY = 'oidcprovider_logout';

    /** @var \helper_plugin_oidcprovider */
    protected $h;

    public function __construct(\helper_plugin_oidcprovider $helper)
    {
        $this->h = $helper;
    }

    public function handle(Input $input): void
    {
        global $INPUT;

        // which app, and is the hint genuine?
        $hint = $input->str('id_token_hint');
        $claims = $hint === '' ? null : Jwt::verify($hint, $this->h->getJwks());
        if ($claims !== null && ($claims['iss'] ?? '') !== $this->h->getIssuer()) $claims = null;
        $hintAud = $claims === null ? '' : (string)(is_array($claims['aud'] ?? null) ? ($claims['aud'][0] ?? '') : ($claims['aud'] ?? ''));

        $clientId = $input->str('client_id');
        if ($clientId !== '' && $hintAud !== '' && $clientId !== $hintAud) {
            $this->page(400, 'logout_bad_title', hsc($this->h->getLang('logout_mismatch')));
        }
        if ($clientId === '') $clientId = $hintAud;
        $client = $clientId === '' ? null : $this->h->getClientStore()->get($clientId);

        // where to go afterwards: only a registered address
        $return = $input->str('post_logout_redirect_uri');
        $state = $input->has('state') ? $input->str('state') : null;
        $returnOk = $return !== '' && $client !== null && !empty($client['enabled'])
            && in_array($return, (array)($client['post_logout_redirect_uris'] ?? []), true);

        // ask first unless the hint proves the request comes from the signed-in person's app session
        $user = $INPUT->server->str('REMOTE_USER');
        $hintMatches = $claims !== null && $user !== ''
            && hash_equals($this->h->getSubjectStore()->forUser($user), (string)($claims['sub'] ?? ''));
        if ($user !== '' && !$hintMatches && !$this->confirmed($input)) {
            $this->askToConfirm($client, $clientId, $returnOk ? $return : '', $state);
        }
        unset($_SESSION[DOKU_COOKIE][self::SESSION_KEY]);

        if ($user !== '') {
            auth_logoff();
            $this->h->audit('signout', array_filter([
                'user' => $user, 'client' => $clientId, 'client_name' => $client['name'] ?? '',
            ], 'strlen'));
        }

        if ($returnOk) {
            session_write_close();
            Page::securityHeaders();
            $url = $return . ($state !== null
                    ? (strpos($return, '?') === false ? '?' : '&') . http_build_query(['state' => $state], '', '&', PHP_QUERY_RFC3986)
                    : '');
            header('Location: ' . $url, true, 302);
            exit;
        }

        $msg = '<p>' . sprintf(hsc($this->h->getLang('logout_done')), hsc($GLOBALS['conf']['title'] ?? 'the wiki')) . '</p>';
        if ($return !== '') $msg .= '<p><small>' . hsc($this->h->getLang('logout_unregistered')) . '</small></p>';
        $this->page(200, 'logout_done_title', $msg, true);
    }

    /**
     * Did the person press "Sign out" on our confirmation page (this session, this form)?
     */
    protected function confirmed(Input $input): bool
    {
        $expected = $_SESSION[DOKU_COOKIE][self::SESSION_KEY] ?? '';
        $given = $input->post->str('confirm');
        return ($_SERVER['REQUEST_METHOD'] ?? '') === 'POST' && is_string($expected) && $expected !== ''
            && hash_equals($expected, $given);
    }

    protected function askToConfirm(?array $client, string $clientId, string $return, ?string $state): void
    {
        $token = Authorize::randomToken();
        $_SESSION[DOKU_COOKIE][self::SESSION_KEY] = $token;

        $fields = ['confirm' => $token, 'client_id' => $clientId, 'post_logout_redirect_uri' => $return];
        if ($state !== null) $fields['state'] = $state;
        $hidden = '';
        foreach ($fields as $k => $v) {
            if ($v !== '') $hidden .= '<input type="hidden" name="' . hsc($k) . '" value="' . hsc($v) . '">';
        }
        $question = $client
            ? sprintf(hsc($this->h->getLang('logout_confirm_app')), hsc($client['name']), hsc($GLOBALS['conf']['title'] ?? ''))
            : sprintf(hsc($this->h->getLang('logout_confirm')), hsc($GLOBALS['conf']['title'] ?? ''));
        $html = '<p>' . $question . '</p>'
            . '<form method="post" action="' . hsc($this->h->getEndpoint('logout')) . '">' . $hidden
            . '<p><button type="submit" style="font-size:1em;padding:0.4em 1.2em">'
            . hsc($this->h->getLang('logout_button')) . '</button> &nbsp; '
            . '<a href="' . hsc(DOKU_URL) . '">' . hsc($this->h->getLang('logout_stay')) . '</a></p></form>';
        session_write_close();
        Page::show(200, $this->h->getLang('logout_confirm_title'), $html);
    }

    protected function page(int $status, string $titleKey, string $html, bool $wikiLink = false): void
    {
        session_write_close();
        Page::show($status, $this->h->getLang($titleKey), $html, $wikiLink ? $this->h->getLang('authz_back_to_wiki') : '');
    }
}
