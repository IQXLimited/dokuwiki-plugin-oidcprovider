<?php

namespace dokuwiki\plugin\oidcprovider\src;

/**
 * Grants and removes app groups (groups starting with the app prefix, e.g. app_) for wiki users.
 *
 * Changes go through the auth backend's modifyUser (via triggerUserMod, so other plugins and the
 * User Manager see them). Only groups with the app prefix are ever touched: this tool can't remove
 * someone's admin or other wiki groups.
 *
 * @license GPL 2 (https://www.gnu.org/licenses/gpl-2.0.html)
 */
class AccessManager
{
    /** @var \dokuwiki\Extension\AuthPlugin */
    protected $auth;

    /** @var string */
    protected $prefix;

    public function __construct($auth, string $prefix)
    {
        $this->auth = $auth;
        $this->prefix = $prefix;
    }

    public function canList(): bool
    {
        return $this->auth && $this->auth->canDo('getUsers');
    }

    public function canEdit(): bool
    {
        return $this->auth && $this->auth->canDo('modGroups');
    }

    /**
     * May this group be managed here? Only groups starting with the app-group prefix (so nothing
     * at all when the prefix is empty), and never the wiki's admin, manager or default groups.
     */
    public function isAppGroup(string $group): bool
    {
        return $group !== '' && $this->prefix !== '' && strpos($group, $this->prefix) === 0
            && $this->auth->cleanGroup($group) === $group
            && preg_match('/^[A-Za-z0-9_.-]+$/', $group)
            && !in_array($group, self::protectedGroups(), true);
    }

    /**
     * Groups that give wiki-wide rights: superuser, manager and the default group.
     *
     * @return string[]
     */
    public static function protectedGroups(): array
    {
        global $conf;
        $out = [(string)($conf['defaultgroup'] ?? 'user')];
        foreach (['superuser', 'manager'] as $k) {
            foreach (explode(',', (string)($conf[$k] ?? '')) as $item) {
                $item = trim($item);
                if ($item !== '' && $item[0] === '@') $out[] = substr($item, 1);
            }
        }
        return $out;
    }

    /**
     * The app groups to show as columns: those in use in the wiki, plus those named by apps.
     *
     * @param string[]|null $wikiGroups
     * @param array[]       $apps
     * @return array<string,string[]> group => names of the apps it grants access to
     */
    public function columns(?array $wikiGroups, array $apps): array
    {
        $cols = [];
        foreach ((array)$wikiGroups as $g) {
            if ($this->isAppGroup($g)) $cols[$g] = [];
        }
        foreach ($apps as $app) {
            foreach ($app['allowed_groups'] as $g) {
                if ($this->isAppGroup($g)) $cols[$g][] = $app['name'];
            }
        }
        ksort($cols, SORT_NATURAL | SORT_FLAG_CASE);
        return $cols;
    }

    /**
     * Users matching a search, filtered by app access, sorted by username, one page of them.
     *
     * @param string $scope all | with (has any app group) | without
     * @return array{users: array<string,array>, total: int}
     */
    public function listUsers(string $search, string $scope, int $page, int $perPage, ?array $groups = null): array
    {
        $all = [];
        if ($search === '') {
            $all = $this->auth->retrieveUsers(0, 0);
        } else {
            $q = preg_quote($search, '/');
            foreach (['user', 'name', 'mail'] as $field) {
                $all += $this->auth->retrieveUsers(0, 0, [$field => $q]);
            }
        }
        if ($scope === 'with' || $scope === 'without') {
            $all = array_filter($all, function ($info) use ($scope, $groups) {
                return $this->hasAccess((array)($info['grps'] ?? []), $groups) === ($scope === 'with');
            });
        }
        uksort($all, 'strnatcasecmp');
        $total = count($all);
        return ['users' => array_slice($all, max(0, $page - 1) * $perPage, $perPage, true), 'total' => $total];
    }

    /**
     * How many people are in any of these groups (any app group if null).
     */
    public function countWith(?array $groups = null): int
    {
        $n = 0;
        foreach ($this->auth->retrieveUsers(0, 0) as $info) {
            if ($this->hasAccess((array)($info['grps'] ?? []), $groups)) $n++;
        }
        return $n;
    }

    /**
     * @param string[]      $userGroups
     * @param string[]|null $groups the groups that count (null: any app group)
     */
    protected function hasAccess(array $userGroups, ?array $groups): bool
    {
        return $groups === null
            ? (bool)array_filter($userGroups, [$this, 'isAppGroup'])
            : (bool)array_intersect($userGroups, $groups);
    }

    /**
     * Short column labels for one app's groups, dropping the part they all share:
     * app_bookstack, app_bookstack_admin, app_bookstack_tns => '', 'admin', 'tns'.
     * The group everyone else extends (app_bookstack) gets '' (shown as the app's base group).
     *
     * @param string[] $groups
     * @return array<string,string> group => label ('' for the base group)
     */
    public function shortLabels(array $groups): array
    {
        $groups = array_values(array_unique($groups));
        $out = [];
        if (!$groups) return $out;

        // a base group that all the others extend with "_something"
        $base = null;
        foreach ($groups as $b) {
            $ok = true;
            foreach ($groups as $g) {
                if ($g !== $b && strpos($g, $b . '_') !== 0) { $ok = false; break; }
            }
            if ($ok) { $base = $b; break; }
        }
        if ($base !== null) {
            $cut = strlen($base) + 1;
        } else {
            // longest common prefix, cut back to the last underscore
            $p = $groups[0];
            foreach ($groups as $g) {
                while ($p !== '' && strpos($g, $p) !== 0) $p = substr($p, 0, -1);
            }
            $cut = strrpos($p, '_') === false ? 0 : strrpos($p, '_') + 1;
        }
        foreach ($groups as $g) {
            $out[$g] = $g === $base ? '' : (substr($g, $cut) ?: $g);
        }
        return $out;
    }

    /**
     * Set which of the given app groups a user is in, leaving all their other groups alone.
     *
     * @param string[] $managed the app groups being edited (columns shown)
     * @param string[] $wanted  which of those the user should be in
     * @return array{added: string[], removed: string[]}|null null if the user doesn't exist
     */
    public function setGroups(string $user, array $managed, array $wanted): ?array
    {
        $info = $this->auth->getUserData($user);
        if (!$info) return null;
        $managed = array_filter($managed, [$this, 'isAppGroup']);
        $wanted = array_intersect(array_filter($wanted, [$this, 'isAppGroup']), $managed);

        $current = array_map('strval', (array)($info['grps'] ?? []));
        $keep = array_diff($current, $managed);
        $new = array_values(array_unique(array_merge($keep, $wanted)));

        $added = array_values(array_diff($new, $current));
        $removed = array_values(array_diff($current, $new));
        if ($added || $removed) {
            if (!$this->auth->triggerUserMod('modify', [$user, ['grps' => $new]])) {
                throw new \RuntimeException("Could not update $user");
            }
        }
        return ['added' => $added, 'removed' => $removed];
    }

    /**
     * Add or remove one app group for many users.
     *
     * @param string[] $users
     * @return array{changed: string[], unchanged: string[], unknown: string[]}
     */
    public function bulk(array $users, string $group, bool $add): array
    {
        if (!$this->isAppGroup($group)) throw new \InvalidArgumentException('Not an app group');
        $out = ['changed' => [], 'unchanged' => [], 'unknown' => []];
        foreach ($users as $user) {
            $user = $this->auth->cleanUser($user);
            $info = $user === '' ? false : $this->auth->getUserData($user);
            if (!$info) {
                $out['unknown'][] = $user;
                continue;
            }
            $in = in_array($group, (array)$info['grps'], true);
            if ($in === $add) {
                $out['unchanged'][] = $user;
                continue;
            }
            $this->setGroups($user, [$group], $add ? [$group] : []);
            $out['changed'][] = $user;
        }
        return $out;
    }
}
