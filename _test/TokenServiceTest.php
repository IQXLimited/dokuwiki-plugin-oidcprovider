<?php

namespace dokuwiki\plugin\oidcprovider\test;

use DokuWikiTest;
use dokuwiki\plugin\oidcprovider\src\Authorize;
use dokuwiki\plugin\oidcprovider\src\Jwt;
use dokuwiki\plugin\oidcprovider\src\OAuthError;
use dokuwiki\plugin\oidcprovider\src\TokenService;

/**
 * The token endpoint and the ways its tokens stop working (security review fixes).
 *
 * @group plugin_oidcprovider
 * @group plugins
 */
class TokenServiceTest extends DokuWikiTest
{
    protected $pluginsEnabled = ['oidcprovider'];

    /** @var \helper_plugin_oidcprovider */
    protected $h;

    /** @var string */
    protected $cid;

    /** @var string */
    protected $secret;

    protected const RURI = 'https://app.example/cb';
    protected const VER = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';
    protected const CHAL = 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM';

    public function setUp(): void
    {
        global $conf, $auth;
        parent::setUp();
        // (data folder first: the hooks below load the helper, which then keeps its folder)
        $conf['plugin']['oidcprovider']['data_dir'] = TMP_DIR . '/oidcdata_' . bin2hex(random_bytes(4));
        $auth->triggerUserMod('delete', [['alice', 'alice2', 'dave']]);     // users persist between tests
        $this->h = new \helper_plugin_oidcprovider();
        $this->h->generateKey();
        [$this->cid, $this->secret] = $this->h->getClientStore()->create([
            'name' => 'App', 'type' => 'confidential', 'redirect_uris' => [self::RURI],
            'allowed_groups' => ['app_x'], 'extra_users' => [],
        ]);
        $this->user('alice', 'Alice One', ['user', 'app_x']);
    }

    protected function user(string $name, string $full, array $groups): void
    {
        global $auth;
        $this->assertTrue((bool)$auth->triggerUserMod('create', [$name, 'pw', $full, "$name@example.com", $groups]));
    }

    /** A code as /authorize would issue it */
    protected function code(string $user, array $scope = ['openid', 'profile', 'offline_access']): string
    {
        $code = Authorize::randomToken();
        $this->h->getShortStore()->put('code', $code, [
            'client_id' => $this->cid, 'redirect_uri' => self::RURI, 'user' => $user,
            'sub' => $this->h->getSubjectStore()->forUser($user), 'scope' => $scope, 'nonce' => null,
            'code_challenge' => self::CHAL, 'auth_time' => null, 'iat' => microtime(true),
        ], 60);
        return $code;
    }

    protected function post(array $p): array
    {
        return (new TokenService($this->h))->token($p + ['client_id' => $this->cid, 'client_secret' => $this->secret], []);
    }

    protected function exchange(string $code, array $extra = []): array
    {
        return $this->post($extra + ['grant_type' => 'authorization_code', 'code' => $code,
                'redirect_uri' => self::RURI, 'code_verifier' => self::VER]);
    }

    protected function refresh(string $rt, array $extra = []): array
    {
        return $this->post($extra + ['grant_type' => 'refresh_token', 'refresh_token' => $rt]);
    }

    protected function userinfo(string $at): array
    {
        return (new TokenService($this->h))->userinfo([], ['HTTP_AUTHORIZATION' => "Bearer $at"]);
    }

    protected function assertRefused(callable $fn, string $error = 'invalid_grant'): void
    {
        try {
            $fn();
            $this->fail("expected $error");
        } catch (OAuthError $e) {
            $this->assertSame($error, $e->error, $e->getMessage());
        }
    }

    protected function claims(array $tokens): array
    {
        return json_decode(Jwt::unb64(explode('.', $tokens['id_token'])[1]), true);
    }

    public function testRecreatedUsernameDoesNotInheritTokens(): void
    {
        global $auth;
        $t = $this->exchange($this->code('alice'));
        $old = $this->claims($t)['sub'];

        $auth->triggerUserMod('delete', [['alice']]);
        $this->user('alice', 'Alice TWO', ['user', 'app_x']);

        $this->assertRefused(fn() => $this->refresh($t['refresh_token']));
        $this->assertRefused(fn() => $this->userinfo($t['access_token']), 'invalid_token');

        // the new alice gets her own ID
        $new = $this->claims($this->exchange($this->code('alice')))['sub'];
        $this->assertNotSame($old, $new);
    }

    public function testRenamedUserKeepsTokensAndNameIsNotInherited(): void
    {
        global $auth;
        $t = $this->exchange($this->code('alice'));
        $sub = $this->claims($t)['sub'];

        $auth->triggerUserMod('modify', ['alice', ['user' => 'alice2']]);
        $this->user('alice', 'Alice TWO', ['user', 'app_x']);

        $r = $this->refresh($t['refresh_token']);
        $c = $this->claims($r);
        $this->assertSame($sub, $c['sub']);
        $this->assertSame('alice2', $c['preferred_username']);
        $this->assertSame('alice2', $this->userinfo($r['access_token'])['preferred_username']);
    }

    public function testFailedExchangeDoesNotBurnTheCode(): void
    {
        $code = $this->code('alice');
        $this->assertRefused(fn() => $this->exchange($code, ['code_verifier' => str_repeat('a', 43)]));
        $this->assertRefused(fn() => $this->exchange($code, ['redirect_uri' => 'https://app.example/other']));
        $this->assertArrayHasKey('access_token', $this->exchange($code));
    }

    public function testReplayedCodeRevokesTokens(): void
    {
        $code = $this->code('alice');
        $t = $this->exchange($code);
        $this->assertRefused(fn() => $this->exchange($code));
        $this->assertRefused(fn() => $this->userinfo($t['access_token']), 'invalid_token');
        $this->assertRefused(fn() => $this->refresh($t['refresh_token']));
    }

    public function testRevocationCannotBeUndoneByARefreshInFlight(): void
    {
        $t = $this->exchange($this->code('alice'));
        $store = $this->h->getShortStore();
        // what a refresh racing with a revocation would do: write the family record back afterwards
        $code = $this->code('alice');
        $t2 = $this->exchange($code);
        $this->assertRefused(fn() => $this->exchange($code));      // revoked
        $store->put('family', TokenService::familyFor($code), ['client_id' => $this->cid, 'user' => 'alice',
            'sub' => $this->claims($t2)['sub'], 'created' => microtime(true)], 3600);
        $this->assertRefused(fn() => $this->userinfo($t2['access_token']), 'invalid_token');
        $this->assertArrayHasKey('sub', $this->userinfo($t['access_token']), 'other sign-ins unaffected');
    }

    public function testBadRefreshScopeDoesNotBurnTheToken(): void
    {
        $t = $this->exchange($this->code('alice'));
        $this->assertRefused(fn() => $this->refresh($t['refresh_token'], ['scope' => 'openid email']), 'invalid_scope');
        $this->assertArrayHasKey('refresh_token', $this->refresh($t['refresh_token']));
    }

    public function testOldRefreshTokenReuseRevokesFamily(): void
    {
        $t = $this->exchange($this->code('alice'));
        $r = $this->refresh($t['refresh_token']);
        $this->assertRefused(fn() => $this->refresh($t['refresh_token']));
        $this->assertRefused(fn() => $this->refresh($r['refresh_token']));
    }

    public function testDisablingAnAppEndsSignInsForGood(): void
    {
        $t = $this->exchange($this->code('alice'));
        $clients = $this->h->getClientStore();
        $clients->setEnabled($this->cid, false);
        usleep(1000);
        $clients->setEnabled($this->cid, true);
        $this->assertRefused(fn() => $this->refresh($t['refresh_token']));
        $this->assertRefused(fn() => $this->userinfo($t['access_token']), 'invalid_token');
        // new sign-ins work
        $this->assertArrayHasKey('refresh_token', $this->exchange($this->code('alice')));
    }

    public function testNewSecretAndRevokeEndSignIns(): void
    {
        $t = $this->exchange($this->code('alice'));
        $this->secret = $this->h->getClientStore()->regenerateSecret($this->cid);
        $this->assertRefused(fn() => $this->refresh($t['refresh_token']));

        $t = $this->exchange($this->code('alice'));
        $this->h->getClientStore()->revokeSignIns($this->cid);
        $this->assertRefused(fn() => $this->refresh($t['refresh_token']));
    }

    public function testLosingAGroupEndsTokensForGood(): void
    {
        global $auth;
        $t = $this->exchange($this->code('alice'));
        $kept = $this->exchange($this->code('alice'));

        // gaining a group, or losing one this app doesn't use, changes nothing
        $auth->triggerUserMod('modify', ['alice', ['grps' => ['user', 'app_x', 'app_y']]]);
        $kept = $this->refresh($kept['refresh_token']);
        $auth->triggerUserMod('modify', ['alice', ['grps' => ['user', 'app_x']]]);
        $kept = $this->refresh($kept['refresh_token']);

        // losing the app's group ends every sign-in to it, even after the group is given back
        $auth->triggerUserMod('modify', ['alice', ['grps' => ['user']]]);
        $auth->triggerUserMod('modify', ['alice', ['grps' => ['user', 'app_x']]]);
        $this->assertRefused(fn() => $this->refresh($kept['refresh_token']));
        $this->assertRefused(fn() => $this->refresh($t['refresh_token']));
        $this->assertArrayHasKey('access_token', $this->exchange($this->code('alice')));
    }

    public function testCreatingAnAccountForgetsAStaleSubject(): void
    {
        $s = $this->h->getSubjectStore();
        $stale = $s->forUser('dave');           // left over, e.g. removed outside the wiki
        $this->user('dave', 'Dave', ['user', 'app_x']);
        $this->assertNull($s->peek('dave'));
        $this->assertNotSame($stale, $s->forUser('dave'));
        $this->assertNull($s->userFor($stale));
    }
}
