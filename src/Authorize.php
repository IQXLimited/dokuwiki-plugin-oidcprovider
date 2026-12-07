<?php

namespace dokuwiki\plugin\oidcprovider\src;

use dokuwiki\Input\Input;

/**
 * The authorization endpoint: <issuer>/authorize
 *
 * 1. Validate the app and its redirect URI. Until both are trusted, problems are shown on an error
 *    page here — never sent to the redirect URI (that would be an open redirect).
 * 2. Validate the rest of the request; problems go back to the app as error=… on its redirect URI.
 * 3. Not signed in to the wiki: park the request (5 minutes), remember its ID in the wiki session
 *    and send the browser to the wiki's own login page. After login, the plugin's DOKUWIKI_STARTED
 *    hook sends the browser back here with ?resume=<id>.
 * 4. Signed in: check the user may use this app (wiki groups). No → "no access" page.
 * 5. If the app is set to ask for approval and the person hasn't approved these scopes before,
 *    show what will be shared, with Allow / Cancel.
 * 6. Issue a single-use code (60 s) and redirect to the app with code, state and iss.
 *
 * @license GPL 2 (https://www.gnu.org/licenses/gpl-2.0.html)
 */
class Authorize
{
    public const PENDING_TTL = 600;

    /** How long a sign-in waits for the wiki login (seconds) */
    public const LOGIN_TTL = 300;

    /** Hidden field on the login form that ties the login to the parked sign-in */
    public const LOGIN_FIELD = 'oidc_pending';
    public const CODE_TTL = 60;
    public const SESSION_KEY = 'oidcprovider_pending';
    public const CONSENT_KEY = 'oidcprovider_consent';
    public const REAUTH_KEY = 'oidcprovider_reauth';

    /** Where the time of the last password login is kept in the wiki session (see action.php) */
    public const AUTH_TIME_KEY = 'oidcprovider_auth';

    /**
     * Request parameters we read, with the longest value accepted. Longer ones are refused before
     * anything is stored, so nobody can park megabytes in the short-lived store. state and nonce
     * get their own (shorter) limits below, reported back to the app.
     */
    protected const PARAMS = [
        'client_id' => 256, 'redirect_uri' => 2048, 'response_type' => 64, 'response_mode' => 64,
        'scope' => 1024, 'state' => 4096, 'nonce' => 4096, 'code_challenge' => 256,
        'code_challenge_method' => 32, 'prompt' => 128, 'max_age' => 32, 'request' => null, 'request_uri' => null,
    ];

    /** Scopes this provider understands; others are silently dropped */
    public const SCOPES = ['openid', 'profile', 'email', 'groups', 'offline_access'];

    /** @var \helper_plugin_oidcprovider */
    protected $h;

    public function __construct(\helper_plugin_oidcprovider $helper)
    {
        $this->h = $helper;
    }

    /**
     * Handle the request. Always ends by sending a redirect or a page.
     */
    public function handle(Input $input): void
    {
        $method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
        if ($method !== 'GET' && $method !== 'POST') {
            header('Allow: GET, POST');
            $this->errorPage(405, 'authz_bad_request_title', hsc($this->h->getLang('authz_method')));
        }
        if ($input->post->has('consent')) {
            $this->decide($input);
            return;
        }
        if ($input->post->has('reauth')) {
            $this->signInAgain($input);
            return;
        }
        $fresh = false;     // did the user just log in for this request?
        if ($input->has('resume')) {
            $params = $this->resume($input->str('resume'));
            $fresh = true;
        } else {
            if (self::repeatedParams(array_keys(self::PARAMS), (string)($_SERVER['QUERY_STRING'] ?? ''),
                $method === 'POST' ? self::formBody() : '')) {
                $this->errorPage(400, 'authz_bad_request_title', hsc($this->h->getLang('authz_repeated')));
            }
            $params = [];
            foreach (self::PARAMS as $p => $max) {
                if (!$input->has($p)) continue;
                // request objects aren't supported: only note that one was sent
                $value = $max === null ? '1' : $input->str($p);
                if ($max !== null && strlen($value) > $max) {
                    $this->errorPage(400, 'authz_bad_request_title', hsc($this->h->getLang('authz_too_long')));
                }
                $params[$p] = $value;
            }
        }
        $this->process($params, $fresh);
    }

    /**
     * The raw body of a form POST (empty for anything else).
     */
    protected static function formBody(): string
    {
        $type = strtolower((string)($_SERVER['CONTENT_TYPE'] ?? ''));
        if (strpos($type, 'application/x-www-form-urlencoded') !== 0) return '';
        return (string)file_get_contents('php://input');     // already within post_max_size
    }

    /**
     * Is one of these parameters given more than once (in the query, the body or both), or as an
     * array (name[])? RFC 6749 §3.1: request parameters must not be repeated. PHP would quietly
     * keep the last one, so a request could mean different things to us and to whatever is in between.
     *
     * @param string[] $names
     */
    public static function repeatedParams(array $names, string $query, string $body): bool
    {
        $seen = [];
        foreach ([$query, $body] as $part) {
            if ($part === '') continue;
            foreach (explode('&', $part) as $pair) {
                if ($pair === '') continue;
                $key = urldecode(strtok($pair, '='));
                $base = preg_replace('/\[.*$/s', '', $key);
                // PHP reads "." and " " in a name as "_" (response.type=… is response_type)
                $base = strtr($base, '. ', '__');
                if (strpos($key, '[') === false) $key = $base;
                if (!in_array($base, $names, true)) continue;
                if ($base !== $key || isset($seen[$base])) return true;
                $seen[$base] = true;
            }
        }
        return false;
    }

    /**
     * Pick up a request parked before the wiki login. It must belong to this browser session.
     */
    protected function resume(string $id): array
    {
        $mine = $_SESSION[DOKU_COOKIE][self::SESSION_KEY] ?? '';
        unset($_SESSION[DOKU_COOKIE][self::SESSION_KEY]);
        $params = ($id !== '' && is_string($mine) && hash_equals($mine, $id))
            ? $this->h->getShortStore()->take('pending', $id) : null;
        if ($params === null) {
            $this->errorPage(400, 'authz_expired_title', $this->h->getLang('authz_expired'));
        }
        return $params;
    }

    /**
     * @param string|null $decision 'allow' / 'deny' when coming back from the approval screen
     */
    protected function process(array $p, bool $fresh, ?string $decision = null, bool $remember = false): void
    {
        /** @var \dokuwiki\Extension\AuthPlugin $auth */
        global $auth, $INPUT;

        // ── 1. app and redirect URI: errors are shown here ──
        $clientId = $p['client_id'] ?? '';
        $client = $clientId === '' ? null : $this->h->getClientStore()->get($clientId);
        if ($client === null) {
            $this->h->auditNoise('authorize|?', ['detail' => 'unknown client_id: ' . $clientId]);
            $this->errorPage(400, 'authz_bad_request_title', $this->h->getLang('authz_unknown_client'));
        }
        $redirect = $p['redirect_uri'] ?? '';
        if ($redirect === '' || !AccessPolicy::redirectUriMatches($redirect, $client['redirect_uris'], $client['type'])) {
            $this->h->auditNoise('redirect|' . $client['id'], $this->who('', $client, 'redirect_uri not registered: ' . $redirect));
            $this->errorPage(400, 'authz_bad_request_title', $this->h->getLang('authz_bad_redirect'));
        }
        if (empty($client['enabled'])) {
            $this->errorPage(403, 'authz_disabled_title', sprintf(hsc($this->h->getLang('authz_disabled')), hsc($client['name'])));
        }
        $state = $p['state'] ?? null;
        $back = fn(string $error, string $desc) => $this->redirectError($redirect, $error, $desc, $state);

        // ── 2. the rest of the request: errors go back to the app ──
        if (isset($p['request'])) $back('request_not_supported', 'Request objects are not supported');
        if (isset($p['request_uri'])) $back('request_uri_not_supported', 'request_uri is not supported');
        if (($p['response_type'] ?? '') !== 'code') $back('unsupported_response_type', 'Only response_type=code is supported');
        if (isset($p['response_mode']) && $p['response_mode'] !== 'query') $back('invalid_request', 'Only response_mode=query is supported');

        $scopes = array_values(array_intersect(self::SCOPES, preg_split('/ +/', trim($p['scope'] ?? '')) ?: []));
        if (!in_array('openid', $scopes, true)) $back('invalid_scope', 'The openid scope is required');

        // PKCE: required, unless the app has a secret and is set not to require it.
        // If an app sends it anyway, it is checked as usual.
        $challenge = $p['code_challenge'] ?? '';
        $pkceOptional = !empty($client['pkce_optional']) && $client['type'] === AccessPolicy::TYPE_CONFIDENTIAL;
        if ($challenge !== '' || isset($p['code_challenge_method']) || !$pkceOptional) {
            if ($challenge === '' || ($p['code_challenge_method'] ?? '') !== 'S256') {
                $back('invalid_request', 'PKCE is required: code_challenge with code_challenge_method=S256');
            }
            if (!preg_match('/^[A-Za-z0-9_-]{43}$/', $challenge)) $back('invalid_request', 'Malformed code_challenge');
        }

        $nonce = $p['nonce'] ?? null;
        if ($nonce !== null && strlen($nonce) > 512) $back('invalid_request', 'nonce is too long');
        if ($state !== null && strlen($state) > 2048) $back('invalid_request', 'state is too long');

        $prompt = array_values(array_unique(preg_split('/ +/', trim($p['prompt'] ?? ''), -1, PREG_SPLIT_NO_EMPTY) ?: []));
        if (in_array('none', $prompt, true) && count($prompt) > 1) $back('invalid_request', 'prompt=none cannot be combined');

        $maxAge = null;
        if (isset($p['max_age'])) {
            if (!preg_match('/^\d{1,9}$/', $p['max_age'])) $back('invalid_request', 'max_age must be a number of seconds');
            $maxAge = (int)$p['max_age'];
        }

        // what gets parked from here on: only what was understood, in normal form
        $p = array_filter([
            'client_id' => $clientId, 'redirect_uri' => $redirect, 'response_type' => 'code',
            'scope' => implode(' ', $scopes), 'state' => $state, 'nonce' => $nonce,
            'code_challenge' => $challenge !== '' ? $challenge : null,
            'code_challenge_method' => $challenge !== '' ? 'S256' : null,
            'prompt' => $prompt ? implode(' ', $prompt) : null,
            'max_age' => $maxAge !== null ? (string)$maxAge : null,
        ], static fn($v) => $v !== null);

        // ── 3. is someone signed in to the wiki? ──
        $user = $INPUT->server->str('REMOTE_USER');
        if ($user === '') {
            if (in_array('none', $prompt, true)) $back('login_required', 'Not signed in');
            if ($fresh) {
                // came back from the login page but still not signed in — don't loop
                $this->errorPage(400, 'authz_expired_title', $this->h->getLang('authz_expired'));
            }
            $this->parkAndLogin($p);
        }

        // when did they last type their password? (unknown after a "remember me" cookie login)
        $authTime = self::authTime($user) ?? ($fresh ? time() : null);
        // (max_age=0 always means a fresh login, like prompt=login)
        $tooOld = $maxAge !== null && ($authTime === null || $maxAge === 0 || time() - $authTime > $maxAge);
        if (!$fresh && (in_array('login', $prompt, true) || $tooOld)) {
            // the app wants a fresh login: ask first, so a link from anywhere can't sign people out
            if (in_array('none', $prompt, true)) $back('login_required', 'A fresh login is required');
            $this->askToSignInAgain($p, $client, $user);
        }

        // ── 4. may this user use this app? ──
        $info = $auth->getUserData($user);
        if (!$info) {
            $this->errorPage(403, 'authz_denied_title', hsc($this->h->getLang('authz_no_user')));
        }
        $groups = array_map('strval', (array)($info['grps'] ?? []));
        if (!AccessPolicy::canSignIn($client, $user, $groups)) {
            $this->h->audit('denied', $this->who($user, $client, 'not in an allowed group'));
            if (in_array('none', $prompt, true)) $back('access_denied', 'This user may not sign in to this app');
            $this->errorPage(403, 'authz_denied_title',
                sprintf(hsc($this->h->getLang('authz_denied')), hsc($client['name']), hsc($user)));
        }

        // ── 5. approval screen, if the app asks for one ──
        if ($decision === 'deny') {
            $this->h->audit('denied', $this->who($user, $client, 'declined on the approval screen'));
            $back('access_denied', 'The user declined');
        }
        if (!empty($client['consent'])) {
            $consents = $this->h->getConsentStore();
            $sub = $this->h->getSubjectStore()->forUser($user);
            if ($decision === 'allow') {
                if ($remember) $consents->grant($sub, $clientId, $scopes);
            } elseif (in_array('consent', $prompt, true) || !$consents->covers($sub, $clientId, $scopes)) {
                if (in_array('none', $prompt, true)) $back('consent_required', 'The user has not approved this app yet');
                $this->askApproval($p, $fresh, $client, $user, $info, $groups, $scopes);
            }
        }

        // ── 6. issue the code ──
        $code = self::randomToken();
        $this->h->getShortStore()->put('code', $code, [
            'client_id'      => $clientId,
            'redirect_uri'   => $redirect,
            'user'           => $user,
            'sub'            => $this->h->getSubjectStore()->forUser($user),
            'scope'          => $scopes,
            'nonce'          => $nonce,
            'code_challenge' => $challenge,
            'auth_time'      => $authTime,
            'iat'            => microtime(true),
        ], self::CODE_TTL);
        $this->h->audit('signin', $this->who($user, $client, ''));

        $query = array_filter([
            'code'  => $code,
            'state' => $state,
            'iss'   => $this->h->getIssuer(),
        ], static fn($v) => $v !== null);

        // a brief "Signing you in…" page, unless switched off, the person just pressed Allow,
        // or the app asked for a silent sign-in (prompt=none must answer with a plain redirect)
        $delay = (int)$this->h->getConf('signin_delay');
        if ($delay > 0 && $decision === null && !in_array('none', $prompt, true)) {
            $this->signingIn($this->withQuery($redirect, $query), $client, $user, $info, $delay);
        }
        $this->redirectTo($redirect, $query);
    }

    /**
     * "Signing you in to <app>…" for a moment, then on to the app (meta refresh, works without JS).
     */
    protected function signingIn(string $url, array $client, string $user, array $info, int $delay): void
    {
        global $conf;
        $L = fn(string $k) => $this->h->getLang($k);
        $pic = $this->h->getPictureUrl($user, $info);
        $html = '<div class="signing">'
            . ($pic !== null ? '<img src="' . hsc($pic) . '" alt="" width="56" height="56" referrerpolicy="no-referrer">' : '')
            . '<div class="spinner" aria-hidden="true"></div>'
            . '<p>' . sprintf(hsc($L('signing_in_as')), '<b>' . hsc($info['name'] ?? $user) . '</b>', hsc($conf['title'] ?? '')) . '</p>'
            . '<p class="who"><a href="' . hsc($url) . '">' . hsc($L('signing_continue')) . '</a> · '
            . '<a href="' . hsc($this->h->getEndpoint('logout')) . '">' . hsc($L('consent_not_you')) . '</a></p></div>';
        session_write_close();
        Page::show(200, sprintf($L('signing_in_title'), $client['name']), $html, '',
            '<meta http-equiv="refresh" content="' . $delay . ';url=' . hsc($url) . '">');
    }

    protected function withQuery(string $url, array $query): string
    {
        return $url . (strpos($url, '?') === false ? '?' : '&') . http_build_query($query, '', '&', PHP_QUERY_RFC3986);
    }

    /**
     * Show what the app will receive, with Allow / Cancel.
     *
     * The request is parked (10 minutes) under a random ID that is also kept in the wiki session;
     * the form must come back from the same session and the same signed-in user.
     */
    protected function askApproval(array $p, bool $fresh, array $client, string $user, array $info, array $groups,
                                   array $scopes): void
    {
        global $conf;
        $id = self::randomToken();
        $this->h->getShortStore()->put('consent', $id, ['params' => $p, 'fresh' => $fresh, 'user' => $user],
            self::PENDING_TTL);
        $_SESSION[DOKU_COOKIE][self::CONSENT_KEY] = $id;

        $L = fn(string $k) => $this->h->getLang($k);
        $items = ['<li><b>' . hsc($L('consent_openid')) . '</b><small>' . sprintf(hsc($L('consent_openid_hint')), hsc($user)) . '</small></li>'];
        if (in_array('profile', $scopes, true)) {
            $pic = $this->h->getPictureUrl($user, $info);
            $items[] = '<li><b>' . hsc($L($pic ? 'consent_profile_pic' : 'consent_profile')) . '</b><small>'
                . hsc(($info['name'] ?? $user) . ' · ' . $user) . '</small></li>';
        }
        if (in_array('email', $scopes, true) && !empty($info['mail'])) {
            $items[] = '<li><b>' . hsc($L('consent_email')) . '</b><small>' . hsc($info['mail']) . '</small></li>';
        }
        if (in_array('groups', $scopes, true)) {
            $shared = AccessPolicy::groupsClaim($client, $groups, $this->h->getGroupsClaimPrefix());
            $items[] = '<li><b>' . hsc($L('consent_groups')) . '</b><small>'
                . ($shared ? hsc(implode(', ', $shared)) : hsc($L('consent_groups_none'))) . '</small></li>';
        }
        if (in_array('offline_access', $scopes, true)) {
            $items[] = '<li><b>' . hsc($L('consent_offline')) . '</b><small>' . hsc($L('consent_offline_hint')) . '</small></li>';
        }

        $html = '<p>' . sprintf(hsc($L('consent_intro')), '<b>' . hsc($client['name']) . '</b>') . '</p>'
            . '<ul class="scopes">' . implode('', $items) . '</ul>'
            . '<form method="post" action="' . hsc($this->h->getEndpoint('authorize')) . '">'
            . '<input type="hidden" name="consent" value="' . hsc($id) . '">'
            . '<label class="remember"><input type="checkbox" name="remember" value="1"'
            . ($this->h->getConf('consent_remember_default') ? ' checked' : '') . '> '
            . sprintf(hsc($L('consent_remember')), hsc($client['name'])) . '</label>'
            . '<p class="actions"><button type="submit" name="decision" value="allow" class="primary">' . hsc($L('consent_allow'))
            . '</button><button type="submit" name="decision" value="deny">' . hsc($L('consent_deny')) . '</button></p></form>'
            . '<p class="who">' . (($pic = $this->h->getPictureUrl($user, $info)) !== null
                ? '<img src="' . hsc($pic) . '" alt="" width="28" height="28" referrerpolicy="no-referrer"> ' : '')
            . sprintf(hsc($L('consent_signed_in_as')), hsc($info['name'] ?? $user), hsc($conf['title'] ?? ''))
            . ' <a href="' . hsc($this->h->getEndpoint('logout')) . '">' . hsc($L('consent_not_you')) . '</a></p>';
        session_write_close();
        Page::show(200, sprintf($L('consent_title'), $client['name']), $html);
    }

    /**
     * The approval screen was answered.
     */
    protected function decide(Input $input): void
    {
        global $INPUT;
        $id = $input->post->str('consent');
        $mine = $_SESSION[DOKU_COOKIE][self::CONSENT_KEY] ?? '';
        unset($_SESSION[DOKU_COOKIE][self::CONSENT_KEY]);
        $rec = ($id !== '' && is_string($mine) && hash_equals($mine, $id))
            ? $this->h->getShortStore()->take('consent', $id) : null;
        if ($rec === null || $rec['user'] !== $INPUT->server->str('REMOTE_USER')) {
            $this->errorPage(400, 'authz_expired_title', $this->h->getLang('authz_expired'));
        }
        $decision = $input->post->str('decision') === 'allow' ? 'allow' : 'deny';
        $this->process($rec['params'], (bool)$rec['fresh'], $decision, $input->post->bool('remember'));
    }

    /**
     * When this browser session's user last logged in with their password (null if not known).
     */
    public static function authTime(string $user): ?int
    {
        $a = $_SESSION[DOKU_COOKIE][self::AUTH_TIME_KEY] ?? null;
        return is_array($a) && ($a['user'] ?? null) === $user && is_int($a['time'] ?? null) ? $a['time'] : null;
    }

    /**
     * The app asked for a fresh login (prompt=login, or max_age is exceeded). Ask before signing
     * the person out: a plain link must never be able to end someone's wiki session.
     */
    protected function askToSignInAgain(array $p, array $client, string $user): void
    {
        global $conf;
        $id = self::randomToken();
        $this->h->getShortStore()->put('reauth', $id, ['params' => $p, 'user' => $user], self::LOGIN_TTL);
        $_SESSION[DOKU_COOKIE][self::REAUTH_KEY] = $id;

        $L = fn(string $k) => $this->h->getLang($k);
        $html = '<p>' . sprintf(hsc($L('reauth_intro')), '<b>' . hsc($client['name']) . '</b>', hsc($conf['title'] ?? ''),
                '<b>' . hsc($user) . '</b>') . '</p>'
            . '<form method="post" action="' . hsc($this->h->getEndpoint('authorize')) . '">'
            . '<input type="hidden" name="reauth" value="' . hsc($id) . '">'
            . '<p class="actions"><button type="submit" name="decision" value="continue" class="primary">'
            . hsc($L('reauth_continue')) . '</button><button type="submit" name="decision" value="cancel">'
            . hsc($L('reauth_cancel')) . '</button></p></form>';
        session_write_close();
        Page::show(200, $L('reauth_title'), $html);
    }

    /**
     * The "sign in again" question was answered (same session, same user, single use).
     */
    protected function signInAgain(Input $input): void
    {
        global $INPUT;
        $id = $input->post->str('reauth');
        $mine = $_SESSION[DOKU_COOKIE][self::REAUTH_KEY] ?? '';
        unset($_SESSION[DOKU_COOKIE][self::REAUTH_KEY]);
        $rec = ($id !== '' && is_string($mine) && hash_equals($mine, $id))
            ? $this->h->getShortStore()->take('reauth', $id) : null;
        if ($rec === null || $rec['user'] !== $INPUT->server->str('REMOTE_USER')) {
            $this->errorPage(400, 'authz_expired_title', $this->h->getLang('authz_expired'));
        }
        $p = $rec['params'];
        if ($input->post->str('decision') !== 'continue') {
            // the request was checked before it was parked, so its redirect URI is a registered one
            $this->redirectError($p['redirect_uri'], 'login_required', 'The user did not sign in again', $p['state'] ?? null);
        }
        auth_logoff();
        $this->parkAndLogin($p);
    }

    /**
     * Park the request and send the browser to the wiki login page.
     */
    protected function parkAndLogin(array $params): void
    {
        $id = self::randomToken();
        $this->h->getShortStore()->put('pending', $id, $params, self::LOGIN_TTL);
        $_SESSION[DOKU_COOKIE][self::SESSION_KEY] = $id;
        // the ID in the login page's address marks that page (and only that one) as this sign-in's
        $this->redirectTo(wl('', ['do' => 'login', self::LOGIN_FIELD => $id], true, '&'), []);
    }

    protected function who(string $user, array $client, string $detail): array
    {
        return array_filter([
            'user'        => $user,
            'client'      => $client['id'] ?? '',
            'client_name' => $client['name'] ?? '',
            'detail'      => $detail,
        ], 'strlen');
    }

    // ── responses ─────────────────────────────────────────────────────────────

    /**
     * Redirect, appending query parameters to the URL's own.
     */
    protected function redirectTo(string $url, array $query): void
    {
        if ($query) $url = $this->withQuery($url, $query);
        session_write_close();
        Page::securityHeaders();
        header('Location: ' . $url, true, 302);
        exit;
    }

    protected function redirectError(string $redirect, string $error, string $desc, ?string $state): void
    {
        $this->redirectTo($redirect, array_filter([
            'error'             => $error,
            'error_description' => $desc,
            'state'             => $state,
            'iss'               => $this->h->getIssuer(),
        ], static fn($v) => $v !== null));
    }

    protected function errorPage(int $status, string $titleKey, string $html): void
    {
        session_write_close();
        Page::show($status, $this->h->getLang($titleKey), '<p>' . $html . '</p>', $this->h->getLang('authz_back_to_wiki'));
    }

    /**
     * 256 bits of randomness, URL-safe.
     */
    public static function randomToken(): string
    {
        return rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '=');
    }
}
