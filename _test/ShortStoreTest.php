<?php

namespace dokuwiki\plugin\oidcprovider\test;

use DokuWikiTest;
use dokuwiki\plugin\oidcprovider\src\ShortStore;

/**
 * Short-lived records, on the file backend and (when a local Redis is running) on Redis.
 *
 * @group plugin_oidcprovider
 * @group plugins
 */
class ShortStoreTest extends DokuWikiTest
{
    protected $pluginsEnabled = ['oidcprovider'];

    /**
     * @return ShortStore[][]
     */
    public function provideStores(): array
    {
        $dir = TMP_DIR . '/oidcshort_' . bin2hex(random_bytes(4));
        mkdir($dir, 0700, true);
        $stores = ['file' => [new ShortStore(null, '', $dir, 'test-key-1234567890')]];

        if (class_exists('Redis')) {
            $redis = new \Redis();
            try {
                if (@$redis->connect('127.0.0.1', 6379, 0.5)) {
                    $redis->select(15);
                    $stores['redis'] = [new ShortStore($redis, 'oidctest' . bin2hex(random_bytes(3)) . ':', $dir,
                        'test-key-1234567890')];
                }
            } catch (\Throwable $e) {
                // no local Redis: file backend only
            }
        }
        return $stores;
    }

    /**
     * @dataProvider provideStores
     */
    public function testPutGetDelete(ShortStore $s): void
    {
        $s->put('code', 'abc', ['user' => 'alice', 'n' => [1, 2]], 60);
        $this->assertSame(['user' => 'alice', 'n' => [1, 2]], $s->get('code', 'abc'));
        $this->assertSame(['user' => 'alice', 'n' => [1, 2]], $s->get('code', 'abc'), 'get does not consume');
        $this->assertNull($s->get('code', 'abd'));
        $this->assertNull($s->get('pending', 'abc'), 'kinds are separate');
        $s->delete('code', 'abc');
        $this->assertNull($s->get('code', 'abc'));
    }

    /**
     * @dataProvider provideStores
     */
    public function testTakeIsSingleUse(ShortStore $s): void
    {
        $s->put('code', 'once', ['x' => 1], 60);
        $this->assertSame(['x' => 1], $s->take('code', 'once'));
        $this->assertNull($s->take('code', 'once'));
        $this->assertNull($s->get('code', 'once'));
    }

    /**
     * @dataProvider provideStores
     */
    public function testExpiry(ShortStore $s): void
    {
        $s->put('code', 'old', ['x' => 1], -1);
        $this->assertNull($s->get('code', 'old'));
        $this->assertNull($s->take('code', 'old'));
    }

    /**
     * @dataProvider provideStores
     */
    public function testRateCounter(ShortStore $s): void
    {
        $id = 'ip-' . bin2hex(random_bytes(3));
        $this->assertSame(1, $s->hit('rate', $id, 60));
        $this->assertSame(2, $s->hit('rate', $id, 60));
        $this->assertSame(3, $s->hit('rate', $id, 60));
    }

    public function testTamperedFileIsRejected(): void
    {
        $dir = TMP_DIR . '/oidcshort_' . bin2hex(random_bytes(4));
        mkdir($dir, 0700, true);
        $s = new ShortStore(null, '', $dir, 'key-one-1234567890');
        $s->put('code', 'abc', ['user' => 'alice'], 60);

        // edit the record on disk: the signature no longer matches
        $files = glob("$dir/short/code-*");
        $this->assertCount(1, $files);
        $raw = file_get_contents($files[0]);
        $this->assertStringNotContainsString('abc', basename($files[0]), 'ID is hashed in the file name');
        file_put_contents($files[0], str_replace('alice', 'admin', $raw));
        $this->assertNull($s->get('code', 'abc'));

        // a record signed with another key is rejected too
        $s->put('code', 'abc', ['user' => 'alice'], 60);
        $other = new ShortStore(null, '', $dir, 'key-two-1234567890');
        $this->assertNull($other->get('code', 'abc'));

        // and a valid record copied over another ID's file is rejected
        $s->put('code', 'src', ['user' => 'alice'], 60);
        $s->put('code', 'dst', ['user' => 'bob'], 60);
        file_put_contents($this->fileWith($dir, 'bob'), file_get_contents($this->fileWith($dir, 'alice')));
        $this->assertNull($s->get('code', 'dst'), 'record bound to its ID');
    }

    protected function fileWith(string $dir, string $needle): string
    {
        foreach (glob("$dir/short/code-*") as $f) {
            if (strpos(file_get_contents($f), $needle) !== false) return $f;
        }
        $this->fail("no record containing $needle");
    }

    public function testGarbageCollection(): void
    {
        $dir = TMP_DIR . '/oidcshort_' . bin2hex(random_bytes(4));
        mkdir($dir, 0700, true);
        $s = new ShortStore(null, '', $dir, 'key-1234567890123');
        $s->put('code', 'live', ['x' => 1], 60);
        $s->put('code', 'dead', ['x' => 2], 1);
        // age the record on disk past its expiry
        $f = $this->fileWith($dir, '"x":2');
        file_put_contents($f, preg_replace('/^\{"e":\d+/', '{"e":' . (time() - 10), file_get_contents($f)));
        $this->assertCount(2, glob("$dir/short/code-*"));
        $s->collectGarbage();
        $this->assertCount(1, glob("$dir/short/code-*"));
        $this->assertSame(['x' => 1], $s->get('code', 'live'));
    }
}
