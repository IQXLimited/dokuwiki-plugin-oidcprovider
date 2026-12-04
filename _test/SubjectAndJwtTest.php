<?php

namespace dokuwiki\plugin\oidcprovider\test;

use DokuWikiTest;
use dokuwiki\plugin\oidcprovider\src\Jwt;
use dokuwiki\plugin\oidcprovider\src\SubjectStore;

/**
 * Subject IDs (incl. following user renames and deletions) and JWT signing.
 *
 * @group plugin_oidcprovider
 * @group plugins
 */
class SubjectAndJwtTest extends DokuWikiTest
{
    protected $pluginsEnabled = ['oidcprovider'];

    /** @var \helper_plugin_oidcprovider */
    protected $helper;

    public function setUp(): void
    {
        global $conf;
        parent::setUp();
        $conf['plugin']['oidcprovider']['data_dir'] = TMP_DIR . '/oidcdata_' . bin2hex(random_bytes(4));
        $this->helper = new \helper_plugin_oidcprovider();
    }

    public function testSubjectsAreStableAndRandom(): void
    {
        $s = $this->helper->getSubjectStore();
        $a = $s->forUser('alice');
        $this->assertMatchesRegularExpression('/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/', $a);
        $this->assertSame($a, $s->forUser('alice'));
        $this->assertNotSame($a, $s->forUser('bob'));
        $this->assertSame('alice', $s->userFor($a));
        $this->assertNull($s->userFor('nope'));
    }

    public function testForUsersMatchesForUser(): void
    {
        $s = $this->helper->getSubjectStore();
        $a = $s->forUser('ann');
        $all = $s->forUsers(['cat', 'ann', 'dan']);
        $this->assertSame(['cat', 'ann', 'dan'], array_keys($all));
        $this->assertSame($a, $all['ann'], 'existing ID kept');
        $this->assertSame($all['cat'], $s->forUser('cat'), 'new IDs are saved');
        $this->assertSame($all, $s->forUsers(['cat', 'ann', 'dan']));
    }

    public function testRenameAndDeleteViaUserManagerEvents(): void
    {
        /** @var \dokuwiki\Extension\AuthPlugin $auth */
        global $auth;
        $s = $this->helper->getSubjectStore();

        $auth->triggerUserMod('create', ['carol', 'pw', 'Carol', 'carol@example.com', ['user']]);
        $sub = $s->forUser('carol');

        // renamed in the User Manager: keeps the subject
        $this->assertTrue((bool)$auth->triggerUserMod('modify', ['carol', ['user' => 'caroline']]));
        $this->assertSame($sub, $s->forUser('caroline'));
        $this->assertSame('caroline', $s->userFor($sub));

        // deleted: subject forgotten; a new "caroline" gets a different one
        $auth->triggerUserMod('delete', [['caroline']]);
        $this->assertNull($s->userFor($sub));
        $this->assertNotSame($sub, $s->forUser('caroline'));
    }

    public function testJwtSignAndVerify(): void
    {
        $this->helper->generateKey();
        $key = $this->helper->getActiveKey();
        $jwks = $this->helper->getJwks();

        $token = Jwt::sign(['sub' => 'x', 'name' => 'Zoë'], $key);
        $this->assertSame(['sub' => 'x', 'name' => 'Zoë'], Jwt::verify($token, $jwks));

        $header = json_decode(Jwt::unb64(explode('.', $token)[0]), true);
        $this->assertSame(['alg' => 'RS256', 'typ' => 'JWT', 'kid' => $key['kid']], $header);

        // tampered payload fails
        [$h, $p, $sig] = explode('.', $token);
        $evil = Jwt::b64(json_encode(['sub' => 'admin', 'name' => 'Zoë']));
        $this->assertNull(Jwt::verify("$h.$evil.$sig", $jwks));

        // after a rotation, tokens signed by the old key still verify (old key stays published)
        $this->helper->generateKey();
        $this->assertNotNull(Jwt::verify($token, $this->helper->getJwks()));
    }

    public function testHalfHash(): void
    {
        // OIDC Core §3.3.2.11: left half of the SHA-256 hash, base64url
        $t = 'some-access-token';
        $this->assertSame(Jwt::b64(substr(hash('sha256', $t, true), 0, 16)), Jwt::halfHash($t));
        $this->assertSame(22, strlen(Jwt::halfHash($t)));
    }
}
