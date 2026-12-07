<?php

namespace dokuwiki\plugin\oidcprovider\src;

/**
 * Short-lived records: pending sign-ins, authorization codes, refresh tokens, rate-limit counters.
 *
 * Backed by Redis when configured, otherwise by files in the data folder. Either way:
 * - records are stored under a hash of their ID, so the store never holds a usable code or token;
 * - every record is HMAC-signed with a secret kept in the data folder and checked on read, so
 *   another process that can write to Redis can't plant a sign-in;
 * - take() reads and deletes in one atomic step, so a code can only ever be used once.
 *
 * @license GPL 2 (https://www.gnu.org/licenses/gpl-2.0.html)
 */
class ShortStore
{
    /** @var \Redis|null */
    protected $redis;

    /** @var string Redis key prefix */
    protected $prefix;

    /** @var string|null folder for the file backend */
    protected $dir;

    /** @var string HMAC key */
    protected $key;

    /**
     * @param \Redis|null $redis  connected client, or null for the file backend
     * @param string      $dir    data folder (file backend uses <dir>/short/)
     * @param string      $key    secret for signing records
     */
    public function __construct(?\Redis $redis, string $prefix, string $dir, string $key)
    {
        $this->redis = $redis;
        $this->prefix = $prefix;
        $this->key = $key;
        if ($redis === null) {
            $this->dir = rtrim($dir, '/') . '/short';
            if (!is_dir($this->dir) && !@mkdir($this->dir, 0700, true) && !is_dir($this->dir)) {
                throw new \RuntimeException('Cannot create the short-lived data folder');
            }
        }
    }

    public function usesRedis(): bool
    {
        return $this->redis !== null;
    }

    /**
     * Store a record for $ttl seconds (overwrites).
     */
    public function put(string $kind, string $id, array $data, int $ttl): void
    {
        if ($ttl < 1) {         // already expired: nothing to keep
            $this->delete($kind, $id);
            return;
        }
        $exp = time() + $ttl;
        $value = $this->seal($kind, $id, $data, $exp);
        if ($this->redis) {
            if (!$this->redis->set($this->redisKey($kind, $id), $value, ['ex' => $ttl])) {
                throw new \RuntimeException('Redis write failed');
            }
            return;
        }
        $file = $this->file($kind, $id);
        $tmp = $file . '.' . bin2hex(random_bytes(4)) . '.tmp';
        $mask = umask(0077);        // private from the moment it exists
        $ok = @file_put_contents($tmp, $value) !== false && @chmod($tmp, 0600) && @rename($tmp, $file);
        umask($mask);
        if (!$ok) {
            @unlink($tmp);
            throw new \RuntimeException('Short-lived store write failed');
        }
        if (random_int(1, 50) === 1) $this->collectGarbage();
    }

    /**
     * Read a record (null if missing, expired or tampered with).
     */
    public function get(string $kind, string $id): ?array
    {
        if ($this->redis) {
            $value = $this->redis->get($this->redisKey($kind, $id));
        } else {
            $value = @file_get_contents($this->file($kind, $id));
        }
        return is_string($value) ? $this->open($kind, $id, $value) : null;
    }

    /**
     * Read and delete a record in one atomic step (null if missing, expired or tampered with).
     * Of several concurrent callers, at most one gets the record.
     */
    public function take(string $kind, string $id): ?array
    {
        if ($this->redis) {
            $result = $this->redis->multi()->get($this->redisKey($kind, $id))->del($this->redisKey($kind, $id))->exec();
            $value = is_array($result) ? ($result[0] ?? false) : false;
        } else {
            // rename is atomic: only one caller can move the file away
            $file = $this->file($kind, $id);
            $claimed = $file . '.' . bin2hex(random_bytes(6)) . '.taken';
            if (!@rename($file, $claimed)) return null;
            $value = @file_get_contents($claimed);
            @unlink($claimed);
        }
        return is_string($value) ? $this->open($kind, $id, $value) : null;
    }

    public function delete(string $kind, string $id): void
    {
        if ($this->redis) {
            $this->redis->del($this->redisKey($kind, $id));
        } else {
            @unlink($this->file($kind, $id));
        }
    }

    /**
     * Count events in a fixed window (for rate limits). Returns the count including this one.
     */
    public function hit(string $kind, string $id, int $window): int
    {
        if ($this->redis) {
            $k = $this->redisKey($kind, $id);
            $n = (int)$this->redis->incr($k);
            // set the window on the first hit (and repair a counter that somehow lost its expiry)
            if ($n === 1 || $this->redis->ttl($k) === -1) $this->redis->expire($k, $window);
            return $n;
        }
        // file backend: best effort, under a lock
        $file = $this->file($kind, $id);
        $mask = umask(0077);
        $fh = @fopen($file, 'c+');
        umask($mask);
        if ($fh === false) return 0;
        flock($fh, LOCK_EX);
        $data = json_decode((string)stream_get_contents($fh), true);
        $now = time();
        if (!is_array($data) || ($data['e'] ?? 0) <= $now) $data = ['e' => $now + $window, 'n' => 0];
        $data['n']++;
        ftruncate($fh, 0);
        rewind($fh);
        fwrite($fh, json_encode($data));
        flock($fh, LOCK_UN);
        fclose($fh);
        return $data['n'];
    }

    // ── internals ─────────────────────────────────────────────────────────────

    protected function hashId(string $kind, string $id): string
    {
        return hash('sha256', $kind . "\0" . $id);
    }

    protected function redisKey(string $kind, string $id): string
    {
        return $this->prefix . $kind . ':' . $this->hashId($kind, $id);
    }

    protected function file(string $kind, string $id): string
    {
        if (!preg_match('/^[a-z_]+$/', $kind)) throw new \InvalidArgumentException('bad record kind');
        return $this->dir . '/' . $kind . '-' . $this->hashId($kind, $id);
    }

    protected function seal(string $kind, string $id, array $data, int $exp): string
    {
        // expiry first, so garbage collection can read it from the start of the file
        $body = json_encode(['e' => $exp, 'd' => $data], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        return $body . "\n" . $this->mac($kind, $id, $body);
    }

    protected function open(string $kind, string $id, string $value): ?array
    {
        $pos = strrpos($value, "\n");
        if ($pos === false) return null;
        $body = substr($value, 0, $pos);
        if (!hash_equals($this->mac($kind, $id, $body), substr($value, $pos + 1))) return null;
        $rec = json_decode($body, true);
        if (!is_array($rec) || !is_array($rec['d'] ?? null) || (int)($rec['e'] ?? 0) < time()) return null;
        return $rec['d'];
    }

    /**
     * The MAC covers the record's kind and ID too, so a valid record can't be replayed under another key.
     */
    protected function mac(string $kind, string $id, string $body): string
    {
        return hash_hmac('sha256', $kind . "\0" . $this->hashId($kind, $id) . "\0" . $body, $this->key);
    }

    /**
     * Remove expired files (file backend), looking at a few hundred per call, starting at a random
     * place so long-lived records early in the list can't stop the rest from ever being looked at.
     */
    public function collectGarbage(): void
    {
        if ($this->redis) return;
        $now = time();
        $files = glob($this->dir . '/*') ?: [];
        $total = count($files);
        if ($total === 0) return;
        $start = random_int(0, $total - 1);
        for ($i = 0; $i < min(500, $total); $i++) {
            $file = $files[($start + $i) % $total];
            if (preg_match('/\.(tmp|taken)$/', $file)) {
                if (@filemtime($file) < $now - 60) @unlink($file);
                continue;
            }
            $head = (string)@file_get_contents($file, false, null, 0, 4096);
            if (preg_match('/^\{"e":(\d+)/', $head, $m) && (int)$m[1] < $now) @unlink($file);
        }
    }
}
