<?php

use dokuwiki\Extension\Plugin;
use dokuwiki\plugin\oidcprovider\src\AuditLog;
use dokuwiki\plugin\oidcprovider\src\ClientStore;
use dokuwiki\plugin\oidcprovider\src\ConsentStore;
use dokuwiki\plugin\oidcprovider\src\ShortStore;
use dokuwiki\plugin\oidcprovider\src\SubjectStore;

// only run inside DokuWiki (opened directly, this file would just print an error with server paths)
if (!defined('DOKU_INC')) die();

/**
 * OpenID Connect Provider — shared helper
 *
 * Data folder, issuer (and its lock), registered apps, signing keys and the JWKS, Redis status,
 * and the rewrite-rule snippets shown on the admin page.
 *
 * @license GPL 2 (https://www.gnu.org/licenses/gpl-2.0.html)
 */
class helper_plugin_oidcprovider extends Plugin
{
    /** Previous signing keys stay published this long after a rotation */
    public const KEY_RETIRE_SECONDS = 86400;

    /** @var string|null resolved data folder, cached per request */
    protected $dataDir;

    // ── data folder ───────────────────────────────────────────────────────────

    /**
     * The data folder, created if needed. Null if no usable folder could be found.
     *
     * Resolution order: the data_dir setting; the folder chosen on an earlier run
     * (remembered in DokuWiki's meta folder, so web and CLI agree); a new folder
     * next to the web root; a folder inside DokuWiki's own data directory.
     */
    public function getDataDir(): ?string
    {
        global $conf;
        if ($this->dataDir !== null) return $this->dataDir;

        $configured = trim((string)$this->getConf('data_dir'));
        if ($configured !== '') {
            return $this->dataDir = $this->ensureDir($configured) ? rtrim($configured, '/') : null;
        }

        $pointer = $conf['metadir'] . '/oidcprovider.datadir';
        if (is_file($pointer)) {
            $remembered = trim((string)file_get_contents($pointer));
            if ($remembered !== '' && $this->ensureDir($remembered)) return $this->dataDir = $remembered;
        }

        $candidates = [];
        $docRoot = $this->getDocumentRoot();
        if ($docRoot !== null) $candidates[] = dirname($docRoot) . '/oidcprovider-data';
        $candidates[] = dirname($conf['metadir']) . '/oidcprovider';

        foreach ($candidates as $dir) {
            if ($this->ensureDir($dir)) {
                @file_put_contents($pointer, $dir);
                return $this->dataDir = $dir;
            }
        }
        return null;
    }

    /**
     * Create a private folder if it doesn't exist and check it is writable.
     * Also drops deny files in case the folder is reachable by a web server that honours them.
     */
    protected function ensureDir(string $dir): bool
    {
        if (!is_dir($dir) && !@mkdir($dir, 0700, true)) return false;
        if (!is_writable($dir)) return false;
        if (!is_file("$dir/.htaccess")) @file_put_contents("$dir/.htaccess", "Require all denied\nDeny from all\n");
        if (!is_file("$dir/index.html")) @file_put_contents("$dir/index.html", '');
        return true;
    }

    /**
     * The web server's document root, when known (not in CLI).
     */
    public function getDocumentRoot(): ?string
    {
        $root = $_SERVER['DOCUMENT_ROOT'] ?? '';
        if ($root === '') return null;
        $real = realpath($root);
        return $real === false ? null : rtrim($real, '/');
    }

    /**
     * Is the data folder inside the web root? Null if that can't be told (CLI).
     */
    public function isDataDirInsideWebRoot(): ?bool
    {
        $dir = $this->getDataDir();
        $root = $this->getDocumentRoot();
        if ($dir === null || $root === null) return null;
        $real = realpath($dir);
        if ($real === false) return null;
        return $real === $root || strpos($real . '/', $root . '/') === 0;
    }

    /**
     * Write a file atomically with private permissions.
     */
    public function writePrivateFile(string $file, string $content): bool
    {
        $tmp = $file . '.' . bin2hex(random_bytes(4)) . '.tmp';
        $mask = umask(0077);        // private from the moment it exists
        $ok = @file_put_contents($tmp, $content) !== false;
        umask($mask);
        if (!$ok) return false;
        @chmod($tmp, 0600);
        if (!@rename($tmp, $file)) {
            @unlink($tmp);
            return false;
        }
        return true;
    }

    // ── issuer ────────────────────────────────────────────────────────────────

    /**
     * The issuer built from the current settings: <wiki URL>/<issuer_path>
     */
    public function getConfiguredIssuer(): string
    {
        $path = trim((string)$this->getConf('issuer_path'), '/');
        if ($path === '') $path = 'sso';
        return rtrim(DOKU_URL, '/') . '/' . $path;
    }

    /**
     * The issuer recorded when the first app was registered, if any.
     */
    public function getLockedIssuer(): ?string
    {
        $dir = $this->getDataDir();
        if ($dir === null || !is_file("$dir/issuer.lock")) return null;
        $data = json_decode((string)file_get_contents("$dir/issuer.lock"), true);
        return is_array($data) && !empty($data['issuer']) ? (string)$data['issuer'] : null;
    }

    /**
     * The issuer in use: the locked one if there is a lock, otherwise the configured one.
     * Using the lock means a stray settings change can't silently break connected apps.
     */
    public function getIssuer(): string
    {
        return $this->getLockedIssuer() ?? $this->getConfiguredIssuer();
    }

    /**
     * Has the issuer setting been changed since apps were connected?
     */
    public function hasIssuerMismatch(): bool
    {
        $locked = $this->getLockedIssuer();
        return $locked !== null && $locked !== $this->getConfiguredIssuer();
    }

    /**
     * Record the current issuer as the one in use (called when the first app is registered).
     */
    public function lockIssuer(): bool
    {
        if ($this->getLockedIssuer() !== null) return true;
        return $this->writeIssuerLock($this->getConfiguredIssuer());
    }

    /**
     * Switch the lock to the configured issuer (admin confirmed the change).
     */
    public function acceptConfiguredIssuer(): bool
    {
        return $this->writeIssuerLock($this->getConfiguredIssuer());
    }

    protected function writeIssuerLock(string $issuer): bool
    {
        $dir = $this->getDataDir();
        if ($dir === null) return false;
        return $this->writePrivateFile("$dir/issuer.lock", json_encode([
            'issuer'    => $issuer,
            'locked_at' => time(),
        ], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));
    }

    /**
     * Public URL of an endpoint, e.g. getEndpoint('token')
     */
    public function getEndpoint(string $route): string
    {
        return $this->getIssuer() . '/' . ltrim($route, '/');
    }

    // ── apps ──────────────────────────────────────────────────────────────────

    /** @var ClientStore|null */
    protected $clientStore;

    /**
     * The registered apps. Throws if there is no usable data folder.
     */
    public function getClientStore(): ClientStore
    {
        if ($this->clientStore === null) {
            $dir = $this->getDataDir();
            if ($dir === null) throw new \RuntimeException('No usable data folder');
            $this->clientStore = new ClientStore($dir, [$this, 'writePrivateFile']);
        }
        return $this->clientStore;
    }

    // ── short-lived data, audit log ───────────────────────────────────────────

    /** @var ShortStore|null */
    protected $shortStore;

    /**
     * Store for pending sign-ins, codes and tokens: Redis if configured, else files.
     */
    public function getShortStore(): ShortStore
    {
        if ($this->shortStore === null) {
            $dir = $this->getDataDir();
            if ($dir === null) throw new \RuntimeException('No usable data folder');
            $redis = trim((string)$this->getConf('redis_host')) === '' ? null : $this->connectRedis();
            $this->shortStore = new ShortStore($redis, (string)$this->getConf('redis_prefix'), $dir, $this->getRecordKey());
        }
        return $this->shortStore;
    }

    /**
     * Secret for signing short-lived records; created on first use.
     */
    protected function getRecordKey(): string
    {
        $file = $this->getDataDir() . '/record.key';
        $key = is_file($file) ? trim((string)file_get_contents($file)) : '';
        if (strlen($key) < 40) {
            $key = base64_encode(random_bytes(32));
            if (!$this->writePrivateFile($file, $key)) throw new \RuntimeException('Cannot write record.key');
        }
        return $key;
    }

    /**
     * The rate-limit bucket for an address: IPv4 addresses on their own, IPv6 by /64 (one home or
     * server connection usually gets a whole /64, so per address would be no limit at all).
     */
    public static function rateBucket(string $ip): string
    {
        if (strpos($ip, ':') === false) return $ip;
        $bin = @inet_pton($ip);
        if ($bin === false || strlen($bin) !== 16) return $ip;
        return inet_ntop(substr($bin, 0, 8) . str_repeat("\0", 8)) . '/64';
    }

    /**
     * Count this request against the per-IP limit for an endpoint. True if over the limit.
     * Fails open: if the short-lived store is unavailable, nothing is limited here (the endpoint
     * itself will report the store problem).
     */
    public function isRateLimited(string $route): bool
    {
        $limit = (int)$this->getConf('rate_limit');
        if ($limit <= 0) return false;
        $ip = self::rateBucket(clientIP(true));
        try {
            $n = $this->getShortStore()->hit('rate', $route . '|' . $ip, 60);
        } catch (\Throwable $e) {
            return false;
        }
        if ($n === $limit + 1) {
            $this->audit('error', ['detail' => "rate limit reached on $route ($limit per minute)"]);
        }
        return $n > $limit;
    }

    /**
     * Permanent per-user subject IDs (the "sub" claim).
     */
    public function getSubjectStore(): SubjectStore
    {
        $dir = $this->getDataDir();
        if ($dir === null) throw new \RuntimeException('No usable data folder');
        return new SubjectStore($dir, [$this, 'writePrivateFile']);
    }

    /**
     * Remembered approvals (for apps that ask before signing in).
     */
    public function getConsentStore(): ConsentStore
    {
        $dir = $this->getDataDir();
        if ($dir === null) throw new \RuntimeException('No usable data folder');
        return new ConsentStore($dir, [$this, 'writePrivateFile']);
    }

    /**
     * Profile picture URL for the "picture" claim, from the picture_url setting, or null.
     * Placeholders: {email_sha256} {email_md5} (of the trimmed, lower-cased address), {user}.
     */
    public function getPictureUrl(string $user, array $info): ?string
    {
        $tpl = trim((string)$this->getConf('picture_url'));
        if ($tpl === '') return null;
        $mail = strtolower(trim((string)($info['mail'] ?? '')));
        if ($mail === '' && strpos($tpl, '{email_') !== false) return null;
        return strtr($tpl, [
            '{email_sha256}' => hash('sha256', $mail),
            '{email_md5}'    => md5($mail),
            '{user}'         => rawurlencode($user),
        ]);
    }

    public function getAuditLog(): AuditLog
    {
        $dir = $this->getDataDir();
        if ($dir === null) throw new \RuntimeException('No usable data folder');
        return new AuditLog($dir);
    }

    /**
     * Log a sign-in event; never lets a logging problem break a sign-in.
     */
    public function audit(string $event, array $fields): void
    {
        try {
            $this->getAuditLog()->add($event, $fields + ['ip' => clientIP(true)]);
        } catch (\Throwable $e) {
            \dokuwiki\Logger::error('oidcprovider: audit log: ' . $e->getMessage());
        }
    }

    /**
     * Record an error that anyone can cause without signing in, at most once a minute per $key, so
     * a flood of junk requests can't push the real sign-in history out of the log. Free text is
     * cut short.
     */
    public function auditNoise(string $key, array $fields): void
    {
        try {
            if ($this->getShortStore()->hit('audit_noise', $key, 60) > 1) return;
        } catch (\Throwable $e) {
            return;
        }
        if (isset($fields['detail'])) {
            $d = (string)$fields['detail'];
            $fields['detail'] = (strlen($d) > 120 ? substr($d, 0, 120) . '…' : $d) . ' (repeats in the next minute not logged)';
        }
        $this->audit('error', $fields);
    }

    /**
     * Groups that currently have members, if the auth backend can list them. Null if it can't.
     *
     * @return string[]|null
     */
    public function getWikiGroups(): ?array
    {
        /** @var \dokuwiki\Extension\AuthPlugin|null $auth */
        global $auth;
        if (!$auth || !$auth->canDo('getGroups')) return null;
        try {
            $groups = array_map('strval', (array)$auth->retrieveGroups());
        } catch (\Throwable $e) {
            return null;
        }
        sort($groups);
        return array_values(array_unique($groups));
    }

    /**
     * Prefix that selects which groups are sent to apps in the "groups" claim (default app_).
     */
    public function getGroupsClaimPrefix(): string
    {
        return (string)$this->getConf('groups_claim_prefix');
    }

    // ── signing keys ──────────────────────────────────────────────────────────

    /**
     * Key index: list of ['kid','file','created','status' => active|previous,'retire_at'?]
     */
    protected function readKeyIndex(): array
    {
        $dir = $this->getDataDir();
        if ($dir === null || !is_file("$dir/keys/keys.json")) return [];
        $data = json_decode((string)file_get_contents("$dir/keys/keys.json"), true);
        return is_array($data) ? $data : [];
    }

    protected function writeKeyIndex(array $keys): bool
    {
        $dir = $this->getDataDir();
        if ($dir === null) return false;
        return $this->writePrivateFile("$dir/keys/keys.json", json_encode(array_values($keys), JSON_PRETTY_PRINT));
    }

    /** Marker file written when the Setup check could read the data folder over the web */
    public const EXPOSED_MARKER = 'EXPOSED-do-not-sign';

    /**
     * The active signing key: ['kid' => string, 'pem' => string, 'file' => string], or null if
     * none yet. Also null while the data folder is known to be readable from the web: then the
     * key may be in someone else's hands, so nothing is signed with it until that is fixed.
     */
    public function getActiveKey(): ?array
    {
        $dir = $this->getDataDir();
        if ($dir === null || is_file("$dir/" . self::EXPOSED_MARKER)) return null;
        foreach ($this->readKeyIndex() as $k) {
            if (($k['status'] ?? '') !== 'active') continue;
            $pem = @file_get_contents("$dir/keys/" . basename($k['file']));
            if ($pem === false) return null;
            return ['kid' => $k['kid'], 'pem' => $pem, 'file' => basename($k['file'])];
        }
        return null;
    }

    /**
     * Generate a new RSA signing key and make it active. An existing active key is kept
     * in the JWKS as "previous" for KEY_RETIRE_SECONDS, so tokens it signed still verify.
     *
     * @return string the new key id
     * @throws RuntimeException
     */
    public function generateKey(): string
    {
        $dir = $this->getDataDir();
        if ($dir === null) throw new RuntimeException('No usable data folder.');
        if (!is_dir("$dir/keys") && !@mkdir("$dir/keys", 0700, true)) {
            throw new RuntimeException('Cannot create the keys folder.');
        }

        $key = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
        if ($key === false) throw new RuntimeException('OpenSSL could not generate a key: ' . openssl_error_string());
        if (!openssl_pkey_export($key, $pem)) throw new RuntimeException('OpenSSL could not export the key.');

        $jwk = $this->publicJwkFromPem($pem);
        $kid = $jwk['kid'];
        // a random file name: the key ID is public (JWKS), so it mustn't be enough to find the file
        $file = bin2hex(random_bytes(16)) . '.pem';
        if (!$this->writePrivateFile("$dir/keys/$file", $pem)) throw new RuntimeException('Cannot write the key file.');

        $now  = time();
        $keys = [];
        foreach ($this->readKeyIndex() as $k) {
            if (($k['status'] ?? '') === 'active') {
                $k['status'] = 'previous';
                $k['retire_at'] = $now + self::KEY_RETIRE_SECONDS;
            }
            // drop keys whose retirement time has passed
            if (($k['status'] ?? '') === 'previous' && ($k['retire_at'] ?? 0) <= $now) {
                @unlink("$dir/keys/" . basename($k['file']));
                continue;
            }
            $keys[] = $k;
        }
        $keys[] = ['kid' => $kid, 'file' => $file, 'created' => $now, 'status' => 'active'];
        if (!$this->writeKeyIndex($keys)) throw new RuntimeException('Cannot write the key index.');

        return $kid;
    }

    /**
     * Public keys for the JWKS endpoint: the active key plus any not-yet-retired previous keys.
     */
    public function getJwks(): array
    {
        $dir = $this->getDataDir();
        $out = [];
        $now = time();
        foreach ($this->readKeyIndex() as $k) {
            $status = $k['status'] ?? '';
            if ($status === 'previous' && ($k['retire_at'] ?? 0) <= $now) continue;
            if ($status !== 'active' && $status !== 'previous') continue;
            $pem = @file_get_contents("$dir/keys/" . basename($k['file']));
            if ($pem === false) continue;
            $out[] = $this->publicJwkFromPem($pem);
        }
        return ['keys' => $out];
    }

    /**
     * Public JWK for a private key PEM, with an RFC 7638 thumbprint as kid.
     */
    public function publicJwkFromPem(string $pem): array
    {
        $key = openssl_pkey_get_private($pem);
        if ($key === false) throw new RuntimeException('Invalid private key.');
        $details = openssl_pkey_get_details($key);
        $n = self::base64url($details['rsa']['n']);
        $e = self::base64url($details['rsa']['e']);
        // RFC 7638: members in lexicographic order, no whitespace
        $kid = self::base64url(hash('sha256', '{"e":"' . $e . '","kty":"RSA","n":"' . $n . '"}', true));
        return ['kty' => 'RSA', 'use' => 'sig', 'alg' => 'RS256', 'kid' => $kid, 'n' => $n, 'e' => $e];
    }

    public static function base64url(string $bin): string
    {
        return rtrim(strtr(base64_encode($bin), '+/', '-_'), '=');
    }

    // ── Redis ─────────────────────────────────────────────────────────────────

    /**
     * Redis connection status for the admin page.
     *
     * @return array{configured:bool, ok:bool, message:string}
     */
    public function getRedisStatus(): array
    {
        $host = trim((string)$this->getConf('redis_host'));
        if ($host === '') {
            return ['configured' => false, 'ok' => true, 'message' => 'Not configured — using the built-in file store.'];
        }
        if (!class_exists('Redis')) {
            return ['configured' => true, 'ok' => false, 'message' => 'The PHP "redis" extension is not installed.'];
        }
        try {
            $this->connectRedis();
            return ['configured' => true, 'ok' => true, 'message' => "Connected to $host:" . (int)$this->getConf('redis_port') . '.'];
        } catch (Throwable $e) {
            return ['configured' => true, 'ok' => false, 'message' => 'Cannot connect: ' . $e->getMessage()];
        }
    }

    /**
     * A connected Redis client using the plugin settings.
     *
     * @throws RuntimeException
     */
    public function connectRedis(): Redis
    {
        $redis = new Redis();
        $host = trim((string)$this->getConf('redis_host'));
        if (!@$redis->connect($host, (int)$this->getConf('redis_port'), 1.5)) {
            throw new RuntimeException('connection refused');
        }
        $password = conf_decodeString((string)$this->getConf('redis_password'));
        if ($password !== '' && !$redis->auth($password)) throw new RuntimeException('authentication failed');
        if (!$redis->select((int)$this->getConf('redis_db'))) throw new RuntimeException('cannot select database');
        if (!$redis->ping()) throw new RuntimeException('no reply to PING');
        return $redis;
    }

    // ── rewrite rules ─────────────────────────────────────────────────────────

    /**
     * Rewrite rules for the current wiki location and issuer path, per web server.
     *
     * @return array<string,string> label => snippet
     */
    public function getRewriteSnippets(): array
    {
        $base   = trim(DOKU_BASE, '/');                       // e.g. "wiki" or ""
        $prefix = $base === '' ? '' : $base . '/';
        $issuerPath = parse_url($this->getIssuer(), PHP_URL_PATH) ?? '';
        $path   = trim(substr($issuerPath, strlen(rtrim(DOKU_BASE, '/'))), '/'); // e.g. "sso"
        $plugin = 'lib/plugins/oidcprovider';
        $q      = preg_quote($path, '#');

        // Targets are absolute (leading slash): OpenLiteSpeed doesn't resolve relative ones, Apache accepts both.
        // A folder's own .htaccess rewrite rules replace its parents' for everything below it (Apache and
        // OpenLiteSpeed alike), so the rules belong in the wiki folder's .htaccess when it has one.
        return [
            'Apache / OpenLiteSpeed — in the wiki folder\'s .htaccess (recommended)' =>
                "RewriteEngine On\n"
                . "RewriteRule ^$plugin/(vendor|src)/ - [F,L]\n"
                . "RewriteRule ^$q/(.*)\$ /$prefix$plugin/endpoint.php?route=\$1 [L,QSA]",
            'Apache / OpenLiteSpeed — in the web root .htaccess (only if the wiki folder has no .htaccess)' =>
                "RewriteEngine On\n"
                . "RewriteRule ^$prefix$plugin/(vendor|src)/ - [F,L]\n"
                . "RewriteRule ^$prefix$q/(.*)\$ /$prefix$plugin/endpoint.php?route=\$1 [L,QSA]",
            'nginx — in the server block' =>
                "location ^~ /$prefix$plugin/vendor/ { deny all; }\n"
                . "location ^~ /$prefix$plugin/src/ { deny all; }\n"
                . "location ^~ /$prefix$path/ {\n"
                . "    rewrite ^/$prefix$q/(.*)\$ /$prefix$plugin/endpoint.php?route=\$1 last;\n"
                . "}",
        ];
    }
}
