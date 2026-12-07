<?php

namespace dokuwiki\plugin\oidcprovider\test;

use DokuWikiTest;
use dokuwiki\plugin\oidcprovider\src\AccessManager;
use dokuwiki\plugin\oidcprovider\src\AccessPolicy;
use dokuwiki\plugin\oidcprovider\src\Authorize;

/**
 * Request and registration checks added after the security review.
 *
 * @group plugin_oidcprovider
 * @group plugins
 */
class RequestChecksTest extends DokuWikiTest
{
    protected $pluginsEnabled = ['oidcprovider'];

    public function testConfusingRedirectUrisAreRefused(): void
    {
        foreach (['https://evil.example\\.good.example/cb', "https://a.example/\x01", 'https://exämple.com/cb',
                     'https://a.example:0/cb', 'https://a.example:99999/cb', 'http://127.0.0.1:0/cb'] as $uri) {
            $this->assertNotNull(AccessPolicy::validateRedirectUri($uri, AccessPolicy::TYPE_CONFIDENTIAL), $uri);
        }
        $this->assertNull(AccessPolicy::validateRedirectUri('https://a.example:8443/cb?x=1', AccessPolicy::TYPE_CONFIDENTIAL));
    }

    public function testLoopbackMatchingIsExact(): void
    {
        $reg = ['http://127.0.0.1/cb'];
        $this->assertTrue(AccessPolicy::redirectUriMatches('http://127.0.0.1:4321/cb', $reg, AccessPolicy::TYPE_PUBLIC));
        foreach (["http://127.0.0.1:1/cb\n", 'http://127.0.0.1:0/cb', 'http://127.0.0.1:99999/cb'] as $uri) {
            $this->assertFalse(AccessPolicy::redirectUriMatches($uri, $reg, AccessPolicy::TYPE_PUBLIC), json_encode($uri));
        }
    }

    public function testRepeatedParameters(): void
    {
        $names = ['client_id', 'state', 'scope'];
        $this->assertFalse(Authorize::repeatedParams($names, 'route=authorize&client_id=a&state=b&x=1&x=2', ''));
        $this->assertTrue(Authorize::repeatedParams($names, 'client_id=a&client_id=b', ''));
        $this->assertTrue(Authorize::repeatedParams($names, 'state%5B%5D=a', ''));
        $this->assertTrue(Authorize::repeatedParams($names, 'client_id=a', 'client_id=a'));
        $this->assertFalse(Authorize::repeatedParams($names, 'client_id=a', 'scope=openid'));
        $this->assertTrue(Authorize::repeatedParams(['response_type'], 'response_type=code&response.type=token', ''));
        $this->assertTrue(Authorize::repeatedParams(['state'], '', 'pad=' . str_repeat('x', 70000) . '&state=a&state=b'));
    }

    public function testIpv6IsRateLimitedPer64(): void
    {
        $this->assertSame('203.0.113.9', \helper_plugin_oidcprovider::rateBucket('203.0.113.9'));
        $this->assertSame('2a00:23c4:da32:f600::/64', \helper_plugin_oidcprovider::rateBucket('2a00:23c4:da32:f600:1:2:3:4'));
        $this->assertSame(\helper_plugin_oidcprovider::rateBucket('2a00:23c4:da32:f600::1'),
            \helper_plugin_oidcprovider::rateBucket('2a00:23c4:da32:f600:ffff::9'));
    }

    public function testAccessTabNeverManagesWikiWideGroups(): void
    {
        global $auth, $conf;
        $conf['superuser'] = '@admin,@app_boss';
        $conf['manager'] = '@app_mgr';
        $am = new AccessManager($auth, '');
        $this->assertFalse($am->isAppGroup('admin'), 'empty prefix manages nothing');
        $this->assertFalse($am->isAppGroup('app_x'));
        $am = new AccessManager($auth, 'app_');
        $this->assertTrue($am->isAppGroup('app_x'));
        $this->assertFalse($am->isAppGroup('app_boss'));
        $this->assertFalse($am->isAppGroup('app_mgr'));
        $this->assertSame([], $am->setGroups('testuser', ['admin'], ['admin'])['added'] ?? []);
    }
}
