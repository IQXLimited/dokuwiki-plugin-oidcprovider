<?php

namespace dokuwiki\plugin\oidcprovider\test;

use DokuWikiTest;
use dokuwiki\plugin\oidcprovider\src\AccessPolicy;

/**
 * Redirect URI rules, who may sign in, and the groups claim.
 *
 * @group plugin_oidcprovider
 * @group plugins
 */
class AccessPolicyTest extends DokuWikiTest
{
    protected $pluginsEnabled = ['oidcprovider'];

    /**
     * @return array [uri, type, expected error key or null]
     */
    public function provideRedirectUris(): array
    {
        $c = AccessPolicy::TYPE_CONFIDENTIAL;
        $p = AccessPolicy::TYPE_PUBLIC;
        return [
            ['https://app.example.com/callback', $c, null],
            ['https://app.example.com:8443/cb?x=1', $c, null],
            ['http://localhost:3000/callback', $c, null],
            ['http://127.0.0.1/callback', $p, null],
            ['http://[::1]:8080/cb', $p, null],
            ['com.example.app:/callback', $p, null],
            ['http://app.example.com/callback', $c, 'redirect_http'],
            ['http://evil.localhost.example.com/cb', $c, 'redirect_http'],
            ['com.example.app:/callback', $c, 'redirect_scheme'],
            ['myapp:/callback', $p, 'redirect_scheme'],
            ['javascript:alert(1)', $p, 'redirect_scheme'],
            ['https://app.example.com/cb#frag', $c, 'redirect_fragment'],
            ['https://user:pw@app.example.com/cb', $c, 'redirect_invalid'],
            ['https://*.example.com/cb', $c, 'redirect_invalid'],
            ['https:///nohost', $c, 'redirect_invalid'],
            ['/relative/path', $c, 'redirect_invalid'],
            ['HTTPS://app.example.com/cb', $c, 'redirect_invalid'],
            ['', $c, 'redirect_invalid'],
            ['https://app.example.com/a b', $c, 'redirect_invalid'],
        ];
    }

    /**
     * @dataProvider provideRedirectUris
     */
    public function testValidateRedirectUri(string $uri, string $type, ?string $expected): void
    {
        $this->assertSame($expected, AccessPolicy::validateRedirectUri($uri, $type), $uri);
    }

    public function testRedirectUriMatching(): void
    {
        $c = AccessPolicy::TYPE_CONFIDENTIAL;
        $p = AccessPolicy::TYPE_PUBLIC;
        $reg = ['https://app.example.com/cb', 'http://127.0.0.1/desktop'];

        // exact only
        $this->assertTrue(AccessPolicy::redirectUriMatches('https://app.example.com/cb', $reg, $c));
        $this->assertFalse(AccessPolicy::redirectUriMatches('https://app.example.com/cb/', $reg, $c));
        $this->assertFalse(AccessPolicy::redirectUriMatches('https://app.example.com/cb?x=1', $reg, $c));
        $this->assertFalse(AccessPolicy::redirectUriMatches('https://APP.example.com/cb', $reg, $c));

        // loopback IP with any port: public apps only, same path
        $this->assertTrue(AccessPolicy::redirectUriMatches('http://127.0.0.1:51234/desktop', $reg, $p));
        $this->assertFalse(AccessPolicy::redirectUriMatches('http://127.0.0.1:51234/desktop', $reg, $c));
        $this->assertFalse(AccessPolicy::redirectUriMatches('http://127.0.0.1:51234/other', $reg, $p));
        $this->assertFalse(AccessPolicy::redirectUriMatches('http://localhost:51234/desktop', $reg, $p));
        $this->assertFalse(AccessPolicy::redirectUriMatches('http://127.0.0.1.evil.com/desktop', $reg, $p));
    }

    public function testCanSignIn(): void
    {
        $app = ['enabled' => true, 'allowed_groups' => ['app_x', 'internal'], 'extra_users' => ['bob']];

        $this->assertTrue(AccessPolicy::canSignIn($app, 'alice', ['user', 'app_x']));
        $this->assertTrue(AccessPolicy::canSignIn($app, 'carol', ['internal']));
        $this->assertTrue(AccessPolicy::canSignIn($app, 'bob', ['user']), 'extra user');
        $this->assertFalse(AccessPolicy::canSignIn($app, 'dave', ['user']));
        $this->assertFalse(AccessPolicy::canSignIn($app, 'root', ['admin']), 'admins get no free pass');
        $this->assertFalse(AccessPolicy::canSignIn($app, '', ['app_x']), 'no user');

        $disabled = ['enabled' => false] + $app;
        $this->assertFalse(AccessPolicy::canSignIn($disabled, 'alice', ['app_x']), 'disabled app');

        $nobody = ['enabled' => true, 'allowed_groups' => [], 'extra_users' => []];
        $this->assertFalse(AccessPolicy::canSignIn($nobody, 'alice', ['app_x', 'admin']), 'fail closed');
        $this->assertFalse(AccessPolicy::canSignIn(['enabled' => true], 'alice', ['app_x']), 'missing fields');
    }

    public function testGroupsClaim(): void
    {
        $groups = ['user', 'app_x', 'internal', 'app_bookstack', 'app_x'];

        $this->assertSame(['app_bookstack', 'app_x'],
            AccessPolicy::groupsClaim(['groups_claim' => 'prefix'], $groups, 'app_'));
        $this->assertSame(['app_bookstack', 'app_x'], AccessPolicy::groupsClaim([], $groups, 'app_'), 'default is prefix');
        $this->assertSame(['app_bookstack', 'app_x', 'internal', 'user'],
            AccessPolicy::groupsClaim(['groups_claim' => 'all'], $groups, 'app_'));
        $this->assertSame([], AccessPolicy::groupsClaim(['groups_claim' => 'none'], $groups, 'app_'));
        $this->assertSame([], AccessPolicy::groupsClaim(['groups_claim' => 'prefix'], $groups, ''), 'empty prefix sends nothing');
    }

    public function testSplitList(): void
    {
        $this->assertSame(['a', 'b', 'c'], AccessPolicy::splitList(" a, b\nc  a ,"));
        $this->assertSame([], AccessPolicy::splitList(" , \n"));
    }
}
