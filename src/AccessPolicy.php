<?php

namespace dokuwiki\plugin\oidcprovider\src;

/**
 * Pure rules for apps: redirect URI validation and matching, who may sign in, which groups are sent.
 *
 * No DokuWiki dependencies, so it can be unit-tested on its own.
 *
 * @license GPL 2 (https://www.gnu.org/licenses/gpl-2.0.html)
 */
class AccessPolicy
{
    public const TYPE_CONFIDENTIAL = 'confidential';
    public const TYPE_PUBLIC       = 'public';

    public const CLAIM_PREFIX = 'prefix';
    public const CLAIM_ALL    = 'all';
    public const CLAIM_NONE   = 'none';

    /** Loopback hosts allowed with plain http (development servers, desktop apps) */
    protected const LOOPBACK_HOSTS = ['localhost', '127.0.0.1', '[::1]'];

    /**
     * Check a redirect URI for registration.
     *
     * - https with a host: always allowed
     * - http only on a loopback host (localhost, 127.0.0.1, [::1]) — local development and desktop apps
     * - public (desktop/mobile) apps may also use a private-use scheme in reverse-domain form,
     *   e.g. com.example.app:/callback (RFC 8252 §7.1)
     * - never: fragments, credentials in the URL, wildcards, whitespace, backslashes, control or
     *   non-ASCII characters (browsers read https://evil.com\.good.com/ as a link to evil.com),
     *   or a port outside 1-65535
     *
     * @return string|null null if valid, otherwise an error key (see lang file, prefix redirect_)
     */
    public static function validateRedirectUri(string $uri, string $type): ?string
    {
        if ($uri === '' || strlen($uri) > 2000 || preg_match('/[\s*<>"\\\\\x00-\x1f\x7f-\xff]/', $uri)) return 'redirect_invalid';
        $p = parse_url($uri);
        if ($p === false || empty($p['scheme'])) return 'redirect_invalid';
        if (isset($p['port']) && ($p['port'] < 1 || $p['port'] > 65535)) return 'redirect_invalid';
        if (isset($p['fragment']) || strpos($uri, '#') !== false) return 'redirect_fragment';
        if (isset($p['user']) || isset($p['pass'])) return 'redirect_invalid';

        $scheme = $p['scheme'];
        if ($scheme !== strtolower($scheme)) return 'redirect_invalid';

        if ($scheme === 'https') {
            return empty($p['host']) ? 'redirect_invalid' : null;
        }
        if ($scheme === 'http') {
            $host = strtolower($p['host'] ?? '');
            if ($host === '::1') $host = '[::1]';
            return in_array($host, self::LOOPBACK_HOSTS, true) ? null : 'redirect_http';
        }
        // private-use scheme: public apps only, reverse-domain form (contains a dot)
        if ($type === self::TYPE_PUBLIC && preg_match('/^[a-z][a-z0-9+.-]*\.[a-z0-9+.-]+$/', $scheme)) {
            return null;
        }
        return 'redirect_scheme';
    }

    /**
     * Does a redirect URI sent by an app match one of its registered URIs?
     *
     * Exact string comparison, with one exception from RFC 8252 §7.3: for public apps a registered
     * loopback IP URI (http://127.0.0.1/... or http://[::1]/...) matches any port, because desktop
     * apps listen on a port chosen at run time.
     *
     * @param string[] $registered
     */
    public static function redirectUriMatches(string $uri, array $registered, string $type): bool
    {
        if (in_array($uri, $registered, true)) return true;
        if ($type !== self::TYPE_PUBLIC) return false;

        $strip = static function (string $u): ?string {
            if (!preg_match('#^http://(127\.0\.0\.1|\[::1\])(?::(\d{1,5}))?(/[^\x00-\x20\x7f-\xff\\\\]*)?\z#', $u, $m)) return null;
            if (($m[2] ?? '') !== '' && ((int)$m[2] < 1 || (int)$m[2] > 65535)) return null;
            return 'http://' . $m[1] . ($m[3] ?? '');
        };
        $want = $strip($uri);
        if ($want === null) return false;
        foreach ($registered as $r) {
            if ($strip($r) === $want) return true;
        }
        return false;
    }

    /**
     * May this user sign in to this app?
     *
     * Allowed if the app is enabled AND the user is in at least one of its groups or on its
     * extra-users list. No groups and no users = nobody (fail closed). Wiki superusers get
     * no special treatment.
     *
     * @param array    $client     app record (enabled, allowed_groups, extra_users)
     * @param string[] $userGroups the user's wiki groups
     */
    public static function canSignIn(array $client, string $user, array $userGroups): bool
    {
        if (empty($client['enabled']) || $user === '') return false;
        if (in_array($user, (array)($client['extra_users'] ?? []), true)) return true;
        return (bool)array_intersect((array)($client['allowed_groups'] ?? []), $userGroups);
    }

    /**
     * Which of the user's groups go into the "groups" claim for this app.
     *
     * @param string[] $userGroups
     * @return string[]
     */
    public static function groupsClaim(array $client, array $userGroups, string $prefix): array
    {
        switch ($client['groups_claim'] ?? self::CLAIM_PREFIX) {
            case self::CLAIM_ALL:
                $out = $userGroups;
                break;
            case self::CLAIM_NONE:
                return [];
            default:
                if ($prefix === '') return [];
                $out = array_filter($userGroups, static fn($g) => strpos($g, $prefix) === 0);
        }
        $out = array_values(array_unique(array_map('strval', $out)));
        sort($out);
        return $out;
    }

    /**
     * Split a free-text list (commas, spaces or new lines) into unique, non-empty items.
     *
     * @return string[]
     */
    public static function splitList(string $text): array
    {
        $items = preg_split('/[\s,]+/', $text, -1, PREG_SPLIT_NO_EMPTY) ?: [];
        return array_values(array_unique($items));
    }
}
