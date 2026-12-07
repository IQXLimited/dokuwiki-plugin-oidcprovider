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

        $rec = $this->store->take('code', $code);
        if ($rec === null) {
            // a replayed code: whatever was issued for it is compromised
            $used = $this->store->get('code_used', $code);
            if ($used !== null) {
                $this->revokeFamily((string)$used['family']);
                $this->h->audit('error', ['client' => $client['id'], 'client_name' => $client['name'],
                    'user' => (string)($used['user'] ?? ''), 'detail' => 'code reused — tokens revoked']);
            }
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

        [$info, $groups] = $this->userStillAllowed($client, $rec['user']);

        $offline = in_array('offline_access', $rec['scope'], true);
        $family = Authorize::randomToken();
        $this->store->put('family', $family, ['client_id' => $client['id'], 'user' => $rec['user']],
            $offline ? self::REFRESH_TTL : self::ACCESS_TTL + 60);
        $this->store->put('code_used', $code, ['family' => $family, 'user' => $rec['user']], 600);

        return $this->issue($client, $rec['user'], $info, $groups, $rec['scope'], $family,
            $rec['nonce'] ?? null, $rec['auth_time'] ?? null, $offline);
    }

    protected function refresh(array $client, array $post): array
    {
        $token = (string)($post['refresh_token'] ?? '');
        if ($token === '') throw new OAuthError('invalid_request', 'refresh_token is missing');

        $rec = $this->store->take('refresh', $token);
        if ($rec === null) {
            $used = $this->store->get('refresh_used', $token);
            if ($used !== null) {
                // an old, already-replaced refresh token: assume it was stolen
                $this->revokeFamily((string)$used['family']);
                $this->h->audit('error', ['client' => $client['id'], 'client_name' => $client['name'],
                    'user' => (string)($used['user'] ?? ''), 'detail' => 'old refresh token reused — sign-in revoked']);
            }
            throw new OAuthError('invalid_grant', 'The refresh token is invalid, expired or revoked');
        }
        if ($rec['client_id'] !== $client['id']) {
            $this->revokeFamily($rec['family']);
            throw new OAuthError('invalid_grant', 'The refresh token was issued to another app');
        }
        if (!$this->familyAlive($rec['family'])) {
            throw new OAuthError('invalid_grant', 'The refresh token is invalid, expired or revoked');
        }

        // a refresh may narrow the scope, never widen it
        $scope = $rec['scope'];
        if (isset($post['scope']) && trim($post['scope']) !== '') {
            $asked = preg_split('/ +/', trim($post['scope']));
            if (array_diff($asked, $rec['scope'])) throw new OAuthError('invalid_scope', 'Cannot add scopes on refresh');
            $scope = array_values(array_intersect($rec['scope'], $asked));
        }

        try {
            [$info, $groups] = $this->userStillAllowed($client, $rec['user']);
        } catch (OAuthError $e) {
            $this->revokeFamily($rec['family']);
            $this->h->audit('denied', ['client' => $client['id'], 'client_name' => $client['name'],
                'user' => $rec['user'], 'detail' => 'refresh refused: ' . $e->getMessage()]);
            throw $e;
        }

        $this->store->put('refresh_used', $token, ['family' => $rec['family'], 'user' => $rec['user']], self::REFRESH_TTL);
        $this->store->put('family', $rec['family'], ['client_id' => $client['id'], 'user' => $rec['user']],
            self::REFRESH_TTL);

        return $this->issue($client, $rec['user'], $info, $groups, $scope, $rec['family'], null,
            $rec['auth_time'] ?? null, true, $rec['scope']);
    }

    /**
     * Create the access token, id token and (optionally) a refresh token.
     *
     * @param string[]      $scope        scope of this response
     * @param string[]|null $refreshScope scope the new refresh token carries (default: $scope)
     */
    protected function issue(array $client, string $user, array $info, array $groups, array $scope, string $family,
                             ?string $nonce, ?int $authTime, bool $withRefresh, ?array $refreshScope = null): array
    {
        $now = time();
        $access = Authorize::randomToken();
        $this->store->put('access', $access, [
            'client_id' => $client['id'], 'user' => $user, 'scope' => $scope, 'family' => $family,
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
            + $this->userClaims($client, $user, $info, $groups, $scope);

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
                'client_id' => $client['id'], 'user' => $user, 'scope' => $refreshScope ?? $scope,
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
        if ($rec === null || !$this->familyAlive($rec['family'])) throw $fail('The access token is invalid or expired');
        $client = $this->h->getClientStore()->get($rec['client_id']);
        if ($client === null || empty($client['enabled'])) throw $fail('The app is no longer enabled');
        try {
            [$info, $groups] = $this->userStillAllowed($client, $rec['user']);
        } catch (OAuthError $e) {
            throw $fail($e->getMessage());
        }
        return $this->userClaims($client, $rec['user'], $info, $groups, $rec['scope']);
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
        if ($client === null || empty($client['enabled'])) throw $fail();

        if ($client['type'] === AccessPolicy::TYPE_CONFIDENTIAL) {
            if ($secret === null || $secret === '' || !$this->h->getClientStore()->verifySecret($client, $secret)) {
                throw $fail();
            }
        } elseif ($secret !== null && $secret !== '') {
            throw $fail();      // public apps have no secret; sending one means a misconfiguration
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
    protected function userClaims(array $client, string $user, array $info, array $groups, array $scope): array
    {
        $claims = ['sub' => $this->h->getSubjectStore()->forUser($user)];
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

    protected function familyAlive(string $family): bool
    {
        return $family !== '' && $this->store->get('family', $family) !== null;
    }

    protected function revokeFamily(string $family): void
    {
        if ($family !== '') $this->store->delete('family', $family);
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
