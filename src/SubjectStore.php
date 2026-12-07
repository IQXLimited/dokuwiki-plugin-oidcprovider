<?php

namespace dokuwiki\plugin\oidcprovider\src;

/**
 * The "sub" (subject) claim: a random, permanent ID per wiki user, kept in subjects.json.
 *
 * Apps link their accounts to this ID, so it must never change for a person: it is not derived
 * from the username, it follows a renamed user (see the AUTH_USER_CHANGE hook), and it is
 * forgotten when the user is deleted, so a later account with the same name gets a new one.
 *
 * @license GPL 2 (https://www.gnu.org/licenses/gpl-2.0.html)
 */
class SubjectStore
{
    /** @var JsonFile */
    protected $json;

    public function __construct(string $dataDir, callable $writer)
    {
        $this->json = new JsonFile(rtrim($dataDir, '/') . '/subjects.json', $writer);
    }

    /**
     * The user's subject ID, created on first use.
     */
    public function forUser(string $user): string
    {
        $map = $this->json->read()['subjects'] ?? [];
        if (isset($map[$user])) return (string)$map[$user];

        $sub = null;
        $this->json->modify(static function (array $data) use ($user, &$sub) {
            $map = $data['subjects'] ?? [];
            if (!isset($map[$user])) $map[$user] = self::uuid4();   // re-check under the lock
            $sub = $map[$user];
            return ['version' => 1, 'subjects' => $map];
        });
        return $sub;
    }

    /**
     * Subject IDs for several users at once, creating any that are missing (one write).
     *
     * @param string[] $users
     * @return array<string,string> user => subject ID, in the order given
     */
    public function forUsers(array $users): array
    {
        $map = $this->json->read()['subjects'] ?? [];
        if (array_diff($users, array_keys($map))) {
            $this->json->modify(static function (array $data) use ($users, &$map) {
                $map = $data['subjects'] ?? [];
                foreach ($users as $u) {
                    if (!isset($map[$u])) $map[$u] = self::uuid4();
                }
                return ['version' => 1, 'subjects' => $map];
            });
        }
        $out = [];
        foreach ($users as $u) $out[$u] = (string)$map[$u];
        return $out;
    }

    /**
     * The user's subject ID if they have one already (never creates one).
     */
    public function peek(string $user): ?string
    {
        $map = $this->json->read()['subjects'] ?? [];
        return isset($map[$user]) ? (string)$map[$user] : null;
    }

    /**
     * Who has this subject ID? (null if nobody)
     */
    public function userFor(string $sub): ?string
    {
        $user = array_search($sub, $this->json->read()['subjects'] ?? [], true);
        return $user === false ? null : (string)$user;
    }

    /**
     * A user was renamed: keep their subject ID.
     */
    public function rename(string $from, string $to): void
    {
        if ($from === $to) return;
        $this->json->modify(static function (array $data) use ($from, $to) {
            $map = $data['subjects'] ?? [];
            unset($map[$to]);          // a stale ID left under the new name must not survive
            if (isset($map[$from])) {
                $map[$to] = $map[$from];
                unset($map[$from]);
            }
            return ['version' => 1, 'subjects' => $map];
        });
    }

    /**
     * Users were deleted: forget their subject IDs.
     *
     * @param string[] $users
     */
    public function forget(array $users): void
    {
        $this->json->modify(static function (array $data) use ($users) {
            $map = $data['subjects'] ?? [];
            foreach ($users as $u) unset($map[$u]);
            return ['version' => 1, 'subjects' => $map];
        });
    }

    public static function uuid4(): string
    {
        $b = random_bytes(16);
        $b[6] = chr((ord($b[6]) & 0x0f) | 0x40);
        $b[8] = chr((ord($b[8]) & 0x3f) | 0x80);
        return vsprintf('%s%s-%s-%s-%s-%s%s%s', str_split(bin2hex($b), 4));
    }
}
