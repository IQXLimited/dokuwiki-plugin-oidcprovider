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
     * May this group be managed here?
     */
    public function isAppGroup(string $group): bool
    {
        return $group !== '' && ($this->prefix === '' || strpos($group, $this->prefix) === 0)
            && $this->auth->cleanGroup($group) === $group
            && preg_match('/^[A-Za-z0-9_.-]+$/', $group);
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
            if ($this->prefix !== '' && $this->isAppGroup($g)) $cols[$g] = [];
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
    public function listUsers(string $search, string $scope, int $page, int $perPage): array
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
            $all = array_filter($all, function ($info) use ($scope) {
                $has = (bool)array_filter((array)($info['grps'] ?? []), [$this, 'isAppGroup']);
                return $scope === 'with' ? $has : !$has;
            });
        }
        uksort($all, 'strnatcasecmp');
        $total = count($all);
        return ['users' => array_slice($all, max(0, $page - 1) * $perPage, $perPage, true), 'total' => $total];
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
