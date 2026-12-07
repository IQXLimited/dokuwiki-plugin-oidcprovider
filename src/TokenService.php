<?php

namespace dokuwiki\plugin\oidcprovider\src;

/**
 * The back-channel endpoints apps' servers call: token, userinfo, revoke.
 *
 * Tokens are opaque random strings (256 bits); the store keeps only their hashes.
 * - access token: 10 minutes, for the userinfo endpoint
 * - id token: RS256 JWT, 10 minutes
 * - refresh token: 30 days, only with the offline_access scope, replaced on every use
 *
 * Every sign-in starts a token "family". Reusing a replaced refresh token, or replaying a code,
 * revokes the whole family: all its refresh and access tokens stop working.
 *
 * Every code exchange, refresh and userinfo call re-reads the user from the wiki and re-checks
 * the app's groups, so removing someone from a group locks them out at their next refresh.
 *
 * @license GPL 2 (https://www.gnu.org/licenses/gpl-2.0.html)
 */
class TokenService
{
    public const ACCESS_TTL  = 600;
    public const ID_TTL      = 600;
    public const REFRESH_TTL = 2592000;   // 30 days

    /** @var \helper_plugin_oidcprovider */
    protected $h;

    /** @var ShortStore */
    protected $store;

    public function __construct(\helper_plugin_oidcprovider $helper)
    {
        $this->h = $helper;
        $this->store = $helper->getShortStore();
    }

    // ── /token ────────────────────────────────────────────────────────────────

    /**
     * @return array the JSON response
     * @throws OAuthError
     */
    public function token(array $post, array $server): array
    {
        $client = $this->authenticateClient($post, $server);
        switch ($post['grant_type'] ?? '') {
            case 'authorization_code':
                return $this->exchangeCode($client, $post);
            case 'refresh_token':
                return $this->refresh($client, $post);
            default:
                throw new OAuthError('unsupported_grant_type', 'Use authorization_code or refresh_token');
        }
    }

    protected function exchangeCode(array $client, array $post): array
    {
        $code = (string)($post['code'] ?? '');
        if ($code === '') throw new OAuthError('invalid_request', 'code is missing');
        $family = self::familyFor($code);

        // Check everything before using the code up, so a request that fails (wrong app, wrong
        // redirect_uri, wrong verifier) can't destroy someone else's code.
        $rec = $this->store->get('code', $code);
        if ($rec === null) {
            // a replayed code: whatever was issued for it is compromised
            $used = $this->store->get('code_used', $code);
            if ($used !== null) $this->revokeReplayed($client, $family, (string)($used['user'] ?? ''), 'code reused — tokens revoked');
            throw new OAuthError('invalid_grant', 'The code is invalid, expired or already used');
        }
        if ($rec['client_id'] !== $client['id']) throw new OAuthError('invalid_grant', 'The code was issued to another app');
        if (($post['redirect_uri'] ?? '') !== $rec['redirect_uri']) {
            throw new OAuthError('invalid_grant', 'redirect_uri does not match the authorization request');
        }

        $verifier = (string)($post['code_verifier'] ?? '');
        if ((string)$rec['code_challenge'] !== '') {
            if (!preg_match('/^[A-Za-z0-9._~-]{43,128}$/', $verifier)) {
                throw new OAuthError('invalid_grant', 'code_verifier is missing or malformed');
            }
            if (!hash_equals((string)$rec['code_challenge'], Jwt::b64(hash('sha256', $verifier, true)))) {
                throw new OAuthError('invalid_grant', 'code_verifier does not match the code_challenge');
            }
        } elseif ($verifier !== '' || $client['type'] !== AccessPolicy::TYPE_CONFIDENTIAL) {
            // no challenge was sent: only an app that proved itself with its secret gets here
            throw new OAuthError('invalid_grant', 'code_verifier sent but no code_challenge was given');
        }

        // now use it up. The "used" marker goes first, so a replay arriving at any moment from here
        // on finds either the code (and loses the race below) or the marker; either way it revokes.
        $this->store->put('code_used', $code, ['user' => $rec['user']], 600);
        if ($this->store->take('code', $code) === null) {
            $this->revokeReplayed($client, $family, (string)$rec['user'], 'code used twice at once — tokens revoked');
            throw new OAuthError('invalid_grant', 'The code is invalid, expired or already used');
        }

        $sub = (string)($rec['sub'] ?? $this->h->getSubjectStore()->forUser($rec['user']));
        $created = (float)($rec['iat'] ?? 0);
        $user = $this->currentUser($client, $sub, $created);
        [$info, $groups] = $this->userStillAllowed($client, $user);

        $offline = in_array('offline_access', $rec['scope'], true);
        $this->store->put('family', $family, ['client_id' => $client['id'], 'user' => $user, 'sub' => $sub,
            'created' => $created], $offline ? self::REFRESH_TTL : self::ACCESS_TTL + 60);

        return $this->issue($client, $user, $sub, $info, $groups, $rec['scope'], $family,
            $rec['nonce'] ?? null, $rec['auth_time'] ?? null, $offline);
    }

    protected function refresh(array $client, array $post): array
    {
        $token = (string)($post['refresh_token'] ?? '');
        if ($token === '') throw new OAuthError('invalid_request', 'refresh_token is missing');

        $rec = $this->store->get('refresh', $token);
        if ($rec === null) {
            $used = $this->store->get('refresh_used', $token);
            if ($used !== null) {
                // an old, already-replaced refresh token: assume it was stolen
                $this->revokeReplayed($client, (string)$used['family'], (string)($used['user'] ?? ''),
                    'old refresh token reused — sign-in revoked');
            }
            throw new OAuthError('invalid_grant', 'The refresh token is invalid, expired or revoked');
        }
        if ($rec['client_id'] !== $client['id']) {
            // another app holds this app's refresh token: it has leaked
            $this->store->delete('refresh', $token);
            $this->revokeFamily($rec['family']);
            throw new OAuthError('invalid_grant', 'The refresh token was issued to another app');
        }

        // a refresh may narrow the scope, never widen it (checked before the token is used up)
        $scope = $rec['scope'];
        if (isset($post['scope']) && trim($post['scope']) !== '') {
            $asked = preg_split('/ +/', trim($post['scope']));
            if (array_diff($asked, $rec['scope'])) throw new OAuthError('invalid_scope', 'Cannot add scopes on refresh');
            $scope = array_values(array_intersect($rec['scope'], $asked));
        }

        // use it up (marker first, as for codes); two requests racing with the same token count as a reuse
        $this->store->put('refresh_used', $token, ['family' => $rec['family'], 'user' => $rec['user']], self::REFRESH_TTL);
        if ($this->store->take('refresh', $token) === null) {
            $this->revokeReplayed($client, $rec['family'], (string)$rec['user'], 'refresh token used twice at once — sign-in revoked');
            throw new OAuthError('invalid_grant', 'The refresh token is invalid, expired or revoked');
        }

        $fam = $this->liveFamily($rec['family']);
        if ($fam === null) throw new OAuthError('invalid_grant', 'The refresh token is invalid, expired or revoked');

        try {
            $sub = (string)($rec['sub'] ?? $fam['sub'] ?? $this->h->getSubjectStore()->forUser($rec['user']));
            $user = $this->currentUser($client, $sub, (float)($fam['created'] ?? 0));
            [$info, $groups] = $this->userStillAllowed($client, $user);
        } catch (OAuthError $e) {
            $this->revokeFamily($rec['family']);
            $this->h->audit('denied', ['client' => $client['id'], 'client_name' => $client['name'],
                'user' => $rec['user'], 'detail' => 'refresh refused: ' . $e->getMessage()]);
            throw $e;
        }

        // keep the sign-in alive (sliding expiry); a revocation made meanwhile still wins (see liveFamily)
        $this->store->put('family', $rec['family'], ['client_id' => $client['id'], 'user' => $user, 'sub' => $sub,
            'created' => (float)($fam['created'] ?? 0)], self::REFRESH_TTL);

        // The new refresh token keeps the original scope (RFC 6749 §6): narrowing applies to this response only.
        return $this->issue($client, $user, $sub, $info, $groups, $scope, $rec['family'], null,
            $rec['auth_time'] ?? null, true, $rec['scope']);
    }

    /**
     * Create the access token, id token and (optionally) a refresh token.
     *
     * @param string[]      $scope        scope of this response
     * @param string[]|null $refreshScope scope the new refresh token carries (default: $scope)
     */
    protected function issue(array $client, string $user, string $sub, array $info, array $groups, array $scope, string $family,
                             ?string $nonce, ?int $authTime, bool $withRefresh, ?array $refreshScope = null): array
    {
        $now = time();
        $access = Authorize::randomToken();
        $this->store->put('access', $access, [
            'client_id' => $client['id'], 'user' => $user, 'sub' => $sub, 'scope' => $scope, 'family' => $family,
        ], self::ACCESS_TTL);

        $key = $this->h->getActiveKey();
        if ($key === null) throw new \RuntimeException('No signing key — generate one on the admin page');

        $claims = [
                'iss' => $this->h->getIssuer(),
                'aud' => $client['id'],
                'exp' => $now + self::ID_TTL,
                'iat' => $now,
            ] + array_filter([
                'auth_time' => $authTime,
                'nonce'     => $nonce,
            ], static fn($v) => $v !== null)
            + ['at_hash' => Jwt::halfHash($access)]
            + $this->userClaims($client, $user, $sub, $info, $groups, $scope);

        $out = [
            'access_token' => $access,
            'token_type'   => 'Bearer',
            'expires_in'   => self::ACCESS_TTL,
            'scope'        => implode(' ', $scope),
            'id_token'     => Jwt::sign($claims, $key),
        ];
        if ($withRefresh) {
            $refresh = Authorize::randomToken();
            $this->store->put('refresh', $refresh, [
                'client_id' => $client['id'], 'user' => $user, 'sub' => $sub, 'scope' => $refreshScope ?? $scope,
                'family' => $family, 'auth_time' => $authTime,
            ], self::REFRESH_TTL);
            $out['refresh_token'] = $refresh;
        }
        return $out;
    }

    // ── /userinfo ─────────────────────────────────────────────────────────────

    /**
     * @throws OAuthError
     */
    public function userinfo(array $post, array $server): array
    {
        $bearer = self::bearerToken($server);
        $token = $bearer ?? (string)($post['access_token'] ?? '');
        $fail = static fn(string $why) => new OAuthError('invalid_token', $why, 401,
            ['WWW-Authenticate' => 'Bearer error="invalid_token"']);
        if ($token === '') {
            throw new OAuthError('invalid_request', 'Missing access token', 401, ['WWW-Authenticate' => 'Bearer']);
        }

        $rec = $this->store->get('access', $token);
        $fam = $rec === null ? null : $this->liveFamily((string)$rec['family']);
        if ($fam === null) throw $fail('The access token is invalid or expired');
        $client = $this->h->getClientStore()->get($rec['client_id']);
        if ($client === null || empty($client['enabled'])) throw $fail('The app is no longer enabled');
        try {
            $sub = (string)($rec['sub'] ?? $fam['sub'] ?? $this->h->getSubjectStore()->forUser($rec['user']));
            $user = $this->currentUser($client, $sub, (float)($fam['created'] ?? 0));
            [$info, $groups] = $this->userStillAllowed($client, $user);
        } catch (OAuthError $e) {
            throw $fail($e->getMessage());
        }
        return $this->userClaims($client, $user, $sub, $info, $groups, $rec['scope']);
    }

    // ── /revoke (RFC 7009) ────────────────────────────────────────────────────

    /**
     * Revoke a refresh token (and its whole sign-in) or an access token. Unknown tokens are ignored,
     * as the RFC requires.
     *
     * @throws OAuthError
     */
    public function revoke(array $post, array $server): void
    {
        $client = $this->authenticateClient($post, $server);
        $token = (string)($post['token'] ?? '');
        if ($token === '') throw new OAuthError('invalid_request', 'token is missing');

        $rec = $this->store->get('refresh', $token);
        if ($rec !== null && $rec['client_id'] === $client['id']) {
            $this->store->delete('refresh', $token);
            $this->revokeFamily($rec['family']);
            return;
        }
        $rec = $this->store->get('access', $token);
        if ($rec !== null && $rec['client_id'] === $client['id']) {
            $this->store->delete('access', $token);
        }
    }

    // ── shared ────────────────────────────────────────────────────────────────

    /**
     * Identify and authenticate the calling app: client_secret_basic, client_secret_post,
     * or (public apps) just client_id.
     *
     * @throws OAuthError
     */
    public function authenticateClient(array $post, array $server): array
    {
        $basic = self::basicCredentials($server);
        $postId = isset($post['client_id']) ? (string)$post['client_id'] : null;
        $postSecret = isset($post['client_secret']) ? (string)$post['client_secret'] : null;

        if ($basic !== null) {
            if ($postSecret !== null) throw new OAuthError('invalid_request', 'Use one client authentication method');
            [$id, $secret] = $basic;
            if ($postId !== null && $postId !== $id) throw new OAuthError('invalid_request', 'client_id mismatch');
        } else {
            $id = (string)$postId;
            $secret = $postSecret;
        }

        $fail = static fn() => new OAuthError('invalid_client', 'Client authentication failed', 401,
            $basic !== null ? ['WWW-Authenticate' => 'Basic realm="oidcprovider"'] : []);

        $client = $id === '' ? null : $this->h->getClientStore()->get($id);
        $refuse = function (string $why) use ($client, $fail) {
            $this->h->auditNoise('client|' . ($client['id'] ?? '?'), array_filter([
                'client' => $client['id'] ?? '', 'client_name' => $client['name'] ?? '',
                'detail' => 'app authentication failed: ' . $why], 'strlen'));
            return $fail();
        };
        if ($client === null) throw $refuse('unknown client_id');
        if (empty($client['enabled'])) throw $refuse('app disabled');

        if ($client['type'] === AccessPolicy::TYPE_CONFIDENTIAL) {
            if ($secret === null || $secret === '' || !$this->h->getClientStore()->verifySecret($client, $secret)) {
                throw $refuse($secret === null || $secret === '' ? 'no secret' : 'wrong secret');
            }
        } elseif ($secret !== null && $secret !== '') {
            throw $refuse('a secret was sent for an app without one');   // a misconfiguration
        }
        return $client;
    }

    /**
     * Re-read the user and re-check the app's groups.
     *
     * @return array{0:array,1:string[]} [user data, groups]
     * @throws OAuthError
     */
    protected function userStillAllowed(array $client, string $user): array
    {
        /** @var \dokuwiki\Extension\AuthPlugin $auth */
        global $auth;
        $info = $auth ? $auth->getUserData($user) : false;
        if (!$info) throw new OAuthError('invalid_grant', 'The user no longer exists');
        $groups = array_map('strval', (array)($info['grps'] ?? []));
        if (!AccessPolicy::canSignIn($client, $user, $groups)) {
            throw new OAuthError('invalid_grant', 'The user may no longer sign in to this app');
        }
        return [$info, $groups];
    }

    /**
     * Claims about the user, by scope.
     *
     * @param string[] $scope
     */
    protected function userClaims(array $client, string $user, string $sub, array $info, array $groups, array $scope): array
    {
        $claims = ['sub' => $sub];
        if (in_array('profile', $scope, true)) {
            $claims['name'] = (string)($info['name'] ?? $user);
            $claims['preferred_username'] = $user;
            $picture = $this->h->getPictureUrl($user, $info);
            if ($picture !== null) $claims['picture'] = $picture;
        }
        if (in_array('email', $scope, true) && !empty($info['mail'])) {
            $claims['email'] = (string)$info['mail'];
            $claims['email_verified'] = (bool)$this->h->getConf('email_verified');
        }
        if (in_array('groups', $scope, true)) {
            $claims['groups'] = AccessPolicy::groupsClaim($client, $groups, $this->h->getGroupsClaimPrefix());
        }
        return $claims;
    }

    /**
     * The family ("sign-in") record, unless it has expired or been revoked.
     */
    protected function liveFamily(string $family): ?array
    {
        if ($family === '' || $this->store->get('family_revoked', $family) !== null) return null;
        return $this->store->get('family', $family);
    }

    /**
     * Revoke a sign-in: every refresh and access token issued in it stops working.
     *
     * A separate "revoked" marker is written rather than deleting the record, so a refresh that
     * is in progress at the same moment (and writes the family record back) can't undo it.
     */
    protected function revokeFamily(string $family): void
    {
        if ($family === '') return;
        $this->store->put('family_revoked', $family, ['t' => time()], self::REFRESH_TTL);
        $this->store->delete('family', $family);
    }

    protected function revokeReplayed(array $client, string $family, string $user, string $detail): void
    {
        $this->revokeFamily($family);
        $this->h->audit('error', array_filter(['client' => $client['id'], 'client_name' => $client['name'],
            'user' => $user, 'detail' => $detail], 'strlen'));
    }

    /**
     * The sign-in started by a code gets an ID derived from the code, so a request that replays
     * the code (even at the same moment) knows which sign-in to revoke.
     */
    public static function familyFor(string $code): string
    {
        return Jwt::b64(hash('sha256', "family\0" . $code, true));
    }

    /**
     * Who the tokens of a sign-in belong to now.
     *
     * Tokens are tied to the person's subject ID, not their username: a renamed user keeps their
     * tokens, and a new account that reuses a deleted (or renamed) user's name doesn't get them.
     * Also refused: sign-ins started before the app was disabled, got a new secret or had its
     * approvals reset, or before the user lost a group that gave them access to this app.
     *
     * Records from older versions carry no subject ID; for those it is looked up from the username
     * (the old behaviour) until they expire.
     *
     * @param float $created when the sign-in started (0 for sign-ins from older versions)
     * @throws OAuthError
     */
    protected function currentUser(array $client, string $sub, float $created): string
    {
        $user = $this->h->getSubjectStore()->userFor($sub);
        if ($user === null) throw new OAuthError('invalid_grant', 'The user no longer exists');
        if ($created < (float)($client['revoked_before'] ?? 0)) {
            throw new OAuthError('invalid_grant', 'The app has revoked its earlier sign-ins');
        }
        $nbf = $this->store->get('user_revoked', $sub . '|' . $client['id']);
        if ($nbf !== null && $created < (float)($nbf['t'] ?? 0)) {
            throw new OAuthError('invalid_grant', "The user's access has changed since this sign-in");
        }
        return $user;
    }

    /**
     * The Authorization header, wherever the web server put it.
     */
    public static function authorizationHeader(array $server): string
    {
        foreach (['HTTP_AUTHORIZATION', 'REDIRECT_HTTP_AUTHORIZATION', 'REDIRECT_REDIRECT_HTTP_AUTHORIZATION'] as $k) {
            if (!empty($server[$k])) return (string)$server[$k];
        }
        if (isset($server['PHP_AUTH_USER'])) {
            return 'Basic ' . base64_encode($server['PHP_AUTH_USER'] . ':' . ($server['PHP_AUTH_PW'] ?? ''));
        }
        if (function_exists('getallheaders')) {
            foreach ((array)getallheaders() as $name => $value) {
                if (strcasecmp($name, 'Authorization') === 0) return (string)$value;
            }
        }
        return '';
    }

    /**
     * client_secret_basic credentials, form-decoded as RFC 6749 §2.3.1 requires. Null if not used.
     *
     * @return array{0:string,1:string}|null
     * @throws OAuthError
     */
    public static function basicCredentials(array $server): ?array
    {
        $h = self::authorizationHeader($server);
        if (stripos($h, 'basic ') !== 0) return null;
        $raw = base64_decode(trim(substr($h, 6)), true);
        if ($raw === false || strpos($raw, ':') === false) {
            throw new OAuthError('invalid_client', 'Malformed Basic credentials', 401,
                ['WWW-Authenticate' => 'Basic realm="oidcprovider"']);
        }
        [$id, $secret] = explode(':', $raw, 2);
        return [urldecode($id), urldecode($secret)];
    }

    public static function bearerToken(array $server): ?string
    {
        $h = self::authorizationHeader($server);
        if (stripos($h, 'bearer ') !== 0) return null;
        $t = trim(substr($h, 7));
        return $t === '' ? null : $t;
    }
}
