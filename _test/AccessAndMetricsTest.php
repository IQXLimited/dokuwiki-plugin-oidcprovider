<?php

namespace dokuwiki\plugin\oidcprovider\test;

use DokuWikiTest;
use dokuwiki\plugin\oidcprovider\src\AccessManager;
use dokuwiki\plugin\oidcprovider\src\Metrics;

/**
 * Access management (only app groups are ever touched) and sign-in metrics.
 *
 * @group plugin_oidcprovider
 * @group plugins
 */
class AccessAndMetricsTest extends DokuWikiTest
{
    protected $pluginsEnabled = ['oidcprovider'];

    public function testSetGroupsOnlyTouchesAppGroups(): void
    {
        /** @var \dokuwiki\Extension\AuthPlugin $auth */
        global $auth;
        $auth->triggerUserMod('create', ['zed', 'pw', 'Zed', 'zed@example.com', ['user', 'admin', 'app_old']]);
        $am = new AccessManager($auth, 'app_');

        // 'admin' passed as a managed group is ignored; app_old is removed, app_new added
        $res = $am->setGroups('zed', ['app_old', 'app_new', 'admin'], ['app_new']);
        $this->assertSame(['added' => ['app_new'], 'removed' => ['app_old']], $res);
        $groups = $auth->getUserData('zed')['grps'];
        sort($groups);
        $this->assertSame(['admin', 'app_new', 'user'], $groups);

        $this->assertNull($am->setGroups('nobody', ['app_new'], []));
        $this->assertFalse($am->isAppGroup('admin'));
        $this->assertFalse($am->isAppGroup('app_x y'));
        $this->assertTrue($am->isAppGroup('app_bookstack_admin'));
    }

    public function testBulk(): void
    {
        /** @var \dokuwiki\Extension\AuthPlugin $auth */
        global $auth;
        $auth->triggerUserMod('create', ['yan', 'pw', 'Yan', 'yan@example.com', ['user']]);
        $auth->triggerUserMod('create', ['xia', 'pw', 'Xia', 'xia@example.com', ['user', 'app_x']]);
        $am = new AccessManager($auth, 'app_');

        $res = $am->bulk(['yan', 'xia', 'ghost'], 'app_x', true);
        $this->assertSame(['changed' => ['yan'], 'unchanged' => ['xia'], 'unknown' => ['ghost']], $res);
        $this->assertContains('app_x', $auth->getUserData('yan')['grps']);

        $res = $am->bulk(['yan', 'xia'], 'app_x', false);
        $this->assertSame(['yan', 'xia'], $res['changed']);
        $this->assertNotContains('app_x', $auth->getUserData('xia')['grps']);

        $this->expectException(\InvalidArgumentException::class);
        $am->bulk(['yan'], 'admin', true);
    }

    public function testColumns(): void
    {
        global $auth;
        $am = new AccessManager($auth, 'app_');
        $cols = $am->columns(['admin', 'app_b', 'user'], [
            ['name' => 'One', 'allowed_groups' => ['app_a', 'internal']],
            ['name' => 'Two', 'allowed_groups' => ['app_a', 'app_b']],
        ]);
        $this->assertSame(['app_a' => ['One', 'Two'], 'app_b' => ['Two']], $cols);
    }

    public function testShortLabels(): void
    {
        global $auth;
        $am = new AccessManager($auth, 'app_');
        $this->assertSame(
            ['app_bs' => '', 'app_bs_admin' => 'admin', 'app_bs_tns' => 'tns'],
            $am->shortLabels(['app_bs', 'app_bs_admin', 'app_bs_tns'])
        );
        $this->assertSame(
            ['app_bs_admin' => 'admin', 'app_bs_editor' => 'editor'],
            $am->shortLabels(['app_bs_admin', 'app_bs_editor'])
        );
        $this->assertSame(['app_wiki' => ''], $am->shortLabels(['app_wiki']), 'a lone group is the app\'s users');
        $this->assertSame(['app_a' => 'a', 'app_b' => 'b'], $am->shortLabels(['app_a', 'app_b']));
    }

    public function testListAndCountForGroups(): void
    {
        /** @var \dokuwiki\Extension\AuthPlugin $auth */
        global $auth;
        $auth->triggerUserMod('create', ['una', 'pw', 'Una', 'una@example.com', ['user', 'app_p']]);
        $auth->triggerUserMod('create', ['vic', 'pw', 'Vic', 'vic@example.com', ['user', 'app_q']]);
        $am = new AccessManager($auth, 'app_');

        $with = $am->listUsers('', 'with', 1, 50, ['app_p']);
        $this->assertArrayHasKey('una', $with['users']);
        $this->assertArrayNotHasKey('vic', $with['users']);
        $this->assertArrayNotHasKey('una', $am->listUsers('', 'without', 1, 50, ['app_p'])['users']);
        $this->assertArrayHasKey('vic', $am->listUsers('', 'with', 1, 50)['users'], 'any app group');
        $this->assertSame(1, $am->countWith(['app_p']));
        $this->assertSame(2, $am->countWith(['app_p', 'app_q']));
    }

    public function testMetrics(): void
    {
        $now = mktime(12, 0, 0, 6, 15, 2026);
        $day = 86400;
        $apps = ['c1' => ['name' => 'My App'], 'c2' => ['name' => 'BookStack']];
        $events = [
            ['time' => $now - 60, 'event' => 'signin', 'user' => 'alice', 'client' => 'c1'],
            ['time' => $now - 3 * $day, 'event' => 'signin', 'user' => 'bob', 'client' => 'c1'],
            ['time' => $now - 10 * $day, 'event' => 'signin', 'user' => 'alice', 'client' => 'c2'],
            ['time' => $now - 2 * $day, 'event' => 'denied', 'user' => 'eve', 'client' => 'c1'],
            ['time' => $now - 40 * $day, 'event' => 'signin', 'user' => 'old', 'client' => 'c2'],
            ['time' => $now - 5, 'event' => 'error', 'detail' => 'x'],
        ];
        $m = Metrics::compute($events, $apps, $now);
        $this->assertSame(1, $m['signins_today']);
        $this->assertSame(2, $m['signins_7d']);
        $this->assertSame(3, $m['signins_30d']);
        $this->assertSame(2, $m['people_30d']);
        $this->assertSame(1, $m['denied_30d']);
        $this->assertSame(1, $m['errors_30d']);
        $this->assertCount(30, $m['days']);
        $this->assertSame(['signin' => 1, 'denied' => 0], end($m['days']));
        $this->assertSame(['alice' => 2, 'bob' => 1], $m['top_people']);
        $this->assertSame(2, $m['apps']['c1']['signins']);
        $this->assertSame(1, $m['apps']['c1']['denied']);
        $this->assertSame($now - 10 * $day, $m['apps']['c2']['last']);
        $this->assertSame(['c1', 'c2'], array_keys($m['apps']), 'busiest app first');
    }
}
