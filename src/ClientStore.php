<?php

namespace dokuwiki\plugin\oidcprovider\src;

/**
 * Registered apps ("clients"), kept in clients.json in the plugin's data folder.
 *
 * Stored with JsonFile: locked, atomic updates.
 *
 * Client secrets are random 256-bit values and only their SHA-256 hash is stored. A slow password
 * hash adds nothing for a secret with that much entropy; comparisons use hash_equals().
 *
 * @license GPL 2 (https://www.gnu.org/licenses/gpl-2.0.html)
 */
class ClientStore
{
    /** @var JsonFile */
    protected $json;

    public function __construct(string $dataDir, callable $writer)
    {
        $this->json = new JsonFile(rtrim($dataDir, '/') . '/clients.json', $writer);
    }

    /**
     * All apps, keyed by client ID, sorted by name.
     *
     * @return array<string,array>
     */
    public function all(): array
    {
        $clients = $this->read();
        uasort($clients, static fn($a, $b) => strcasecmp($a['name'] ?? '', $b['name'] ?? ''));
        return $clients;
    }

    public function get(string $id): ?array
    {
        $clients = $this->read();
        return $clients[$id] ?? null;
    }

    /**
     * Register a new app. Returns [client ID, secret or null for public apps].
     *
     * @param array $data validated fields (name, type, redirect_uris, allowed_groups, extra_users, groups_claim)
     * @return array{0:string,1:?string}
     */
    public function create(array $data): array
    {
        $id = bin2hex(random_bytes(12));
        $secret = null;
        $now = time();
        $record = $this->clean($data) + ['enabled' => true, 'created' => $now];
        $record['id'] = $id;
        $record['updated'] = $now;
        if ($record['type'] === AccessPolicy::TYPE_CONFIDENTIAL) {
            $secret = self::newSecret();
            $record['secret_hash'] = self::hashSecret($secret);
            $record['secret_created'] = $now;
        }
        $this->modify(static function (array $clients) use ($id, $record) {
            $clients[$id] = $record;
            return $clients;
        });
        return [$id, $secret];
    }

    /**
     * Update an app's settings. Switching a public app to confidential issues a secret (returned);
     * switching to public drops it.
     *
     * @return string|null a new secret if one was issued
     */
    public function update(string $id, array $data): ?string
    {
        $secret = null;
        $this->modify(function (array $clients) use ($id, $data, &$secret) {
            if (!isset($clients[$id])) throw new \RuntimeException('Unknown app');
            $record = $this->clean($data) + $clients[$id];
            if ($record['type'] === AccessPolicy::TYPE_CONFIDENTIAL && empty($record['secret_hash'])) {
                $secret = self::newSecret();
                $record['secret_hash'] = self::hashSecret($secret);
                $record['secret_created'] = time();
            } elseif ($record['type'] === AccessPolicy::TYPE_PUBLIC) {
                unset($record['secret_hash'], $record['secret_created']);
            }
            $record['updated'] = time();
            $clients[$id] = $record;
            return $clients;
        });
        return $secret;
    }

    /**
     * Issue a new secret for a confidential app; the old one, and every token issued so far, stop
     * working at once.
     */
    public function regenerateSecret(string $id): string
    {
        $secret = self::newSecret();
        $this->modify(static function (array $clients) use ($id, $secret) {
            if (($clients[$id]['type'] ?? '') !== AccessPolicy::TYPE_CONFIDENTIAL) {
                throw new \RuntimeException('Only web apps have a secret');
            }
            $clients[$id]['secret_hash'] = self::hashSecret($secret);
            $clients[$id]['secret_created'] = time();
            $clients[$id]['updated'] = time();
            $clients[$id]['revoked_before'] = microtime(true);     // a new secret ends every existing sign-in
            return $clients;
        });
        return $secret;
    }

    /**
     * Switch an app on or off. Switching it off ends every existing sign-in for good: they don't
     * come back when it is switched on again.
     */
    public function setEnabled(string $id, bool $enabled): void
    {
        $this->modify(static function (array $clients) use ($id, $enabled) {
            if (!isset($clients[$id])) throw new \RuntimeException('Unknown app');
            $clients[$id]['enabled'] = $enabled;
            $clients[$id]['updated'] = time();
            if (!$enabled) $clients[$id]['revoked_before'] = microtime(true);
            return $clients;
        });
    }

    /**
     * End every existing sign-in to the app: its refresh and access tokens stop working.
     */
    public function revokeSignIns(string $id): void
    {
        $this->modify(static function (array $clients) use ($id) {
            if (!isset($clients[$id])) throw new \RuntimeException('Unknown app');
            $clients[$id]['revoked_before'] = microtime(true);
            return $clients;
        });
    }

    public function delete(string $id): void
    {
        $this->modify(static function (array $clients) use ($id) {
            unset($clients[$id]);
            return $clients;
        });
    }

    /**
     * Check a client secret in constant time.
     */
    public function verifySecret(array $client, string $secret): bool
    {
        if (($client['type'] ?? '') !== AccessPolicy::TYPE_CONFIDENTIAL || empty($client['secret_hash'])) return false;
        return hash_equals((string)$client['secret_hash'], self::hashSecret($secret));
    }

    public static function newSecret(): string
    {
        return rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '=');
    }

    public static function hashSecret(string $secret): string
    {
        return hash('sha256', $secret);
    }

    // ── storage ───────────────────────────────────────────────────────────────

    /**
     * Keep only the editable fields, in a fixed shape.
     */
    protected function clean(array $data): array
    {
        $out = [];
        foreach (['name', 'type', 'redirect_uris', 'post_logout_redirect_uris', 'allowed_groups', 'extra_users', 'groups_claim', 'consent', 'pkce_optional'] as $k) {
            if (array_key_exists($k, $data)) $out[$k] = $data[$k];
        }
        foreach (['redirect_uris', 'post_logout_redirect_uris', 'allowed_groups', 'extra_users'] as $k) {
            if (isset($out[$k])) $out[$k] = array_values(array_map('strval', (array)$out[$k]));
        }
        if (isset($out['consent'])) $out['consent'] = (bool)$out['consent'];
        // only an app with a secret may skip PKCE
        if (isset($out['pkce_optional'])) {
            $out['pkce_optional'] = (bool)$out['pkce_optional'] && ($out['type'] ?? '') === AccessPolicy::TYPE_CONFIDENTIAL;
        }
        return $out;
    }

    /**
     * @return array<string,array>
     */
    protected function read(): array
    {
        $data = $this->json->read();
        return $data === [] ? [] : $this->readFrom($data);
    }

    /**
     * Locked read-modify-write of the app list.
     *
     * @param callable(array):array $change
     */
    protected function modify(callable $change): void
    {
        $this->json->modify(function (array $data) use ($change) {
            $clients = $data === [] ? [] : $this->readFrom($data);
            return ['version' => 1, 'clients' => $change($clients)];
        });
    }

    protected function readFrom(array $data): array
    {
        if (!isset($data['clients']) || !is_array($data['clients'])) {
            throw new \RuntimeException('clients.json is unreadable');
        }
        return $data['clients'];
    }
}
