<?php

namespace dokuwiki\plugin\oidcprovider\test;

use DokuWikiTest;
use dokuwiki\plugin\oidcprovider\src\AccessPolicy;
use dokuwiki\plugin\oidcprovider\src\ClientStore;

/**
 * Registered apps: create, update, secrets, enable/disable, delete.
 *
 * @group plugin_oidcprovider
 * @group plugins
 */
class ClientStoreTest extends DokuWikiTest
{
    protected $pluginsEnabled = ['oidcprovider'];

    /** @var string */
    protected $dir;

    /** @var ClientStore */
    protected $store;

    public function setUp(): void
    {
        parent::setUp();
        $this->dir = TMP_DIR . '/oidcstore_' . bin2hex(random_bytes(4));
        mkdir($this->dir, 0700, true);
        /** @var \helper_plugin_oidcprovider $helper */
        $helper = plugin_load('helper', 'oidcprovider');
        $this->store = new ClientStore($this->dir, [$helper, 'writePrivateFile']);
    }

    protected function appData(array $override = []): array
    {
        return $override + [
            'name'           => 'My App',
            'type'           => AccessPolicy::TYPE_CONFIDENTIAL,
            'redirect_uris'  => ['https://myapp.example.com/auth/callback'],
            'allowed_groups' => ['app_myapp'],
            'extra_users'    => [],
            'groups_claim'   => AccessPolicy::CLAIM_PREFIX,
        ];
    }

    public function testCreateConfidential(): void
    {
        [$id, $secret] = $this->store->create($this->appData());

        $this->assertMatchesRegularExpression('/^[0-9a-f]{24}$/', $id);
        $this->assertIsString($secret);
        $this->assertGreaterThanOrEqual(43, strlen($secret));

        $app = $this->store->get($id);
        $this->assertSame('My App', $app['name']);
        $this->assertTrue($app['enabled']);
        $this->assertTrue($this->store->verifySecret($app, $secret));
        $this->assertFalse($this->store->verifySecret($app, $secret . 'x'));

        // the secret itself is never written down
        $raw = file_get_contents($this->dir . '/clients.json');
        $this->assertStringNotContainsString($secret, $raw);
        $this->assertSame('600', substr(sprintf('%o', fileperms($this->dir . '/clients.json')), -3));
    }

    public function testCreatePublicHasNoSecret(): void
    {
        [$id, $secret] = $this->store->create($this->appData(['type' => AccessPolicy::TYPE_PUBLIC]));
        $this->assertNull($secret);
        $app = $this->store->get($id);
        $this->assertArrayNotHasKey('secret_hash', $app);
        $this->assertFalse($this->store->verifySecret($app, ''));
    }

    public function testUpdateKeepsSecretAndSwitchesType(): void
    {
        [$id, $secret] = $this->store->create($this->appData());

        $this->assertNull($this->store->update($id, $this->appData(['name' => 'MyApp 2'])));
        $app = $this->store->get($id);
        $this->assertSame('MyApp 2', $app['name']);
        $this->assertTrue($this->store->verifySecret($app, $secret), 'secret kept on edit');

        // to public: secret dropped
        $this->assertNull($this->store->update($id, $this->appData(['type' => AccessPolicy::TYPE_PUBLIC])));
        $this->assertArrayNotHasKey('secret_hash', $this->store->get($id));

        // back to confidential: a new secret is issued
        $new = $this->store->update($id, $this->appData());
        $this->assertIsString($new);
        $this->assertTrue($this->store->verifySecret($this->store->get($id), $new));
        $this->assertFalse($this->store->verifySecret($this->store->get($id), $secret));
    }

    public function testRegenerateSecret(): void
    {
        [$id, $old] = $this->store->create($this->appData());
        $new = $this->store->regenerateSecret($id);
        $app = $this->store->get($id);
        $this->assertNotSame($old, $new);
        $this->assertTrue($this->store->verifySecret($app, $new));
        $this->assertFalse($this->store->verifySecret($app, $old));

        [$pub] = $this->store->create($this->appData(['name' => 'Desk', 'type' => AccessPolicy::TYPE_PUBLIC]));
        $this->expectException(\RuntimeException::class);
        $this->store->regenerateSecret($pub);
    }

    public function testEnableDisableDelete(): void
    {
        [$a] = $this->store->create($this->appData(['name' => 'Bravo']));
        [$b] = $this->store->create($this->appData(['name' => 'alpha']));

        $this->assertSame(['alpha', 'Bravo'], array_column($this->store->all(), 'name'), 'sorted by name');

        $this->store->setEnabled($a, false);
        $this->assertFalse($this->store->get($a)['enabled']);
        $this->store->setEnabled($a, true);
        $this->assertTrue($this->store->get($a)['enabled']);

        $this->store->delete($a);
        $this->assertNull($this->store->get($a));
        $this->assertNotNull($this->store->get($b));
    }

    public function testPkceOptionalOnlyForAppsWithASecret(): void
    {
        [$web] = $this->store->create($this->appData(['pkce_optional' => true]));
        $this->assertTrue($this->store->get($web)['pkce_optional']);

        [$desk] = $this->store->create($this->appData(['name' => 'Desk', 'type' => AccessPolicy::TYPE_PUBLIC, 'pkce_optional' => true]));
        $this->assertFalse($this->store->get($desk)['pkce_optional'], 'desktop/mobile apps always need PKCE');

        [$plain] = $this->store->create($this->appData(['name' => 'Plain']));
        $this->assertEmpty($this->store->get($plain)['pkce_optional'] ?? false, 'required by default');
    }

    public function testUnreadableFileFailsLoudly(): void
    {
        file_put_contents($this->dir . '/clients.json', '{broken');
        $this->expectException(\RuntimeException::class);
        $this->store->all();
    }
}
