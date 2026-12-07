<?php

use dokuwiki\Extension\AdminPlugin;
use dokuwiki\HTTP\DokuHTTPClient;
use dokuwiki\plugin\oidcprovider\src\AccessManager;
use dokuwiki\plugin\oidcprovider\src\AccessPolicy;
use dokuwiki\plugin\oidcprovider\src\Metrics;

// only run inside DokuWiki (opened directly, this file would just print an error with server paths)
if (!defined('DOKU_INC')) die();

/**
 * OpenID Connect Provider — admin page (Admin → Single Sign-On)
 *
 * Tabs: Overview (health and metrics) · Apps (register and edit apps) · Access (grant app groups to
 * people, one by one or in bulk) · Activity (sign-in log) · Setup (checks, endpoints, rewrite rule).
 *
 * Every change is a POST with a security token, followed by a redirect (so reloading never repeats
 * it). A newly issued client secret is carried across that redirect in the session and shown once.
 *
 * @license GPL 2 (https://www.gnu.org/licenses/gpl-2.0.html)
 */
class admin_plugin_oidcprovider extends AdminPlugin
{
    protected const TABS = ['overview', 'apps', 'access', 'activity', 'setup'];
    protected const PER_PAGE_PEOPLE = 100;
    protected const PER_PAGE_EVENTS = 100;

    /** @var helper_plugin_oidcprovider */
    protected $helper;

    /** @var array|null secret to show once: ['id' => client id, 'secret' => secret] */
    protected $reveal;

    /** @var array|null submitted app form values to redisplay after a validation error */
    protected $form;

    public function __construct()
    {
        $this->helper = plugin_load('helper', 'oidcprovider');
    }

    /** @inheritdoc */
    public function forAdminOnly()
    {
        return true;
    }

    /** @inheritdoc */
    public function getMenuSort()
    {
        return 560;
    }

    /** @inheritdoc */
    public function getMenuText($language)
    {
        return $this->getLang('menu');
    }

    // ══ actions ═══════════════════════════════════════════════════════════════

    /** @inheritdoc */
    public function handle()
    {
        global $INPUT;

        // a secret issued by the previous request (shown once, then forgotten)
        if (isset($_SESSION[DOKU_COOKIE]['oidcprovider_reveal'])) {
            $this->reveal = $_SESSION[DOKU_COOKIE]['oidcprovider_reveal'];
            $this->writeSession(static function () {
                unset($_SESSION[DOKU_COOKIE]['oidcprovider_reveal']);
            });
        }

        if (!$INPUT->post->has('oidcprovider_action')) return;
        if (!checkSecurityToken()) return;

        $id = $INPUT->post->str('app');
        try {
            switch ($INPUT->post->str('oidcprovider_action')) {
                case 'generate_key':
                    $kid = $this->helper->generateKey();
                    if ($dir = $this->helper->getDataDir()) $this->checkDataDirPrivacy($dir);   // fail closed early
                    msg(sprintf($this->getLang('key_generated'), hsc($kid)), 1);
                    $this->redirect(['tab' => 'setup']);
                    break;

                case 'accept_issuer':
                    if ($this->helper->acceptConfiguredIssuer()) {
                        msg(sprintf($this->getLang('issuer_accepted'), hsc($this->helper->getIssuer())), 2);
                    }
                    $this->redirect(['tab' => 'setup']);
                    break;

                case 'save_app':
                    $this->saveApp($id);
                    break;

                case 'toggle_app':
                    $enable = $INPUT->post->bool('enable');
                    $this->helper->getClientStore()->setEnabled($id, $enable);
                    msg($this->getLang($enable ? 'app_enabled' : 'app_disabled'), 1);
                    $this->redirect(['app' => $id]);
                    break;

                case 'new_secret':
                    if (!$INPUT->post->bool('confirm')) {
                        msg($this->getLang('confirm_needed'), -1);
                        $this->redirect(['app' => $id]);
                    }
                    $secret = $this->helper->getClientStore()->regenerateSecret($id);
                    $this->stashSecret($id, $secret);
                    msg($this->getLang('secret_regenerated'), 1);
                    $this->redirect(['app' => $id]);
                    break;

                case 'delete_app':
                    if (!$INPUT->post->bool('confirm')) {
                        msg($this->getLang('confirm_needed'), -1);
                        $this->redirect(['app' => $id]);
                    }
                    $app = $this->helper->getClientStore()->get($id);
                    $this->helper->getClientStore()->delete($id);
                    $this->helper->getConsentStore()->forgetApp($id);
                    msg(sprintf($this->getLang('app_deleted'), hsc($app['name'] ?? $id)), 1);
                    $this->redirect(['tab' => 'apps']);
                    break;

                case 'forget_consents':
                    $this->helper->getConsentStore()->forgetApp($id);
                    $this->helper->getClientStore()->revokeSignIns($id);     // and ask again now, not in 30 days
                    msg($this->getLang('consents_forgotten'), 1);
                    $this->redirect(['app' => $id]);
                    break;

                case 'access_save':
                    $this->saveAccessGrid();
                    break;

                case 'access_bulk':
                    $this->saveAccessBulk();
                    break;
            }
        } catch (Throwable $e) {
            msg(sprintf($this->getLang('err_action'), hsc($e->getMessage())), -1);
        }
    }

    /**
     * Validate and store the add/edit app form. On errors, keeps the input for redisplay.
     */
    protected function saveApp(string $id): void
    {
        global $INPUT;
        /** @var \dokuwiki\Extension\AuthPlugin $auth */
        global $auth;

        $store = $this->helper->getClientStore();
        $existing = $id === '' ? null : $store->get($id);
        if ($id !== '' && $existing === null) throw new RuntimeException('Unknown app');

        $lines = static fn(string $field) => array_values(array_unique(array_filter(array_map('trim',
            preg_split('/\R/', $INPUT->post->str($field)) ?: []), 'strlen')));
        $type = $INPUT->post->str('type') === AccessPolicy::TYPE_PUBLIC
            ? AccessPolicy::TYPE_PUBLIC : AccessPolicy::TYPE_CONFIDENTIAL;
        $claim = $INPUT->post->str('groups_claim');
        if (!in_array($claim, [AccessPolicy::CLAIM_PREFIX, AccessPolicy::CLAIM_ALL, AccessPolicy::CLAIM_NONE], true)) {
            $claim = AccessPolicy::CLAIM_PREFIX;
        }
        $data = [
            'name'                      => trim($INPUT->post->str('name')),
            'type'                      => $type,
            'redirect_uris'             => $lines('redirect_uris'),
            'post_logout_redirect_uris' => $lines('post_logout_redirect_uris'),
            'allowed_groups'            => array_values(array_unique(array_filter(array_map([$auth, 'cleanGroup'],
                AccessPolicy::splitList($INPUT->post->str('allowed_groups'))), 'strlen'))),
            'extra_users'               => array_values(array_unique(array_filter(array_map([$auth, 'cleanUser'],
                AccessPolicy::splitList($INPUT->post->str('extra_users'))), 'strlen'))),
            'groups_claim'              => $claim,
            'consent'                   => $INPUT->post->bool('consent'),
            'pkce_optional'             => $type === AccessPolicy::TYPE_CONFIDENTIAL && !$INPUT->post->bool('pkce'),
        ];

        $errors = [];
        if ($data['name'] === '' || mb_strlen($data['name']) > 80) $errors[] = $this->getLang('err_name');
        foreach ($store->all() as $otherId => $other) {
            if ($otherId !== $id && strcasecmp($other['name'] ?? '', $data['name']) === 0) {
                $errors[] = sprintf($this->getLang('err_name_taken'), hsc($data['name']));
            }
        }
        if (!$data['redirect_uris']) $errors[] = $this->getLang('err_redirect_none');
        foreach (array_merge($data['redirect_uris'], $data['post_logout_redirect_uris']) as $uri) {
            $err = AccessPolicy::validateRedirectUri($uri, $type);
            if ($err !== null) $errors[] = sprintf($this->getLang($err), '<code>' . hsc($uri) . '</code>');
        }
        if ($errors) {
            foreach ($errors as $e) msg($e, -1);
            $this->form = $data + ['id' => $id];
            return;
        }

        if ($existing === null) {
            [$id, $secret] = $store->create($data);
            $this->helper->lockIssuer();
            msg(sprintf($this->getLang('app_created'), hsc($data['name'])), 1);
        } else {
            $secret = $store->update($id, $data);
            msg(sprintf($this->getLang('app_saved'), hsc($data['name'])), 1);
        }
        if ($secret !== null) $this->stashSecret($id, $secret);
        foreach ($this->accessWarnings($data) as $w) msg($w, 2);
        $this->redirect(['app' => $id]);
    }

    /**
     * Save the people × app-groups grid (only the rows and columns that were on screen).
     */
    protected function saveAccessGrid(): void
    {
        global $INPUT;
        $am = $this->accessManager();
        if (!$am->canEdit()) throw new RuntimeException($this->getLang('access_readonly'));

        $users = array_map('strval', $INPUT->post->arr('users'));
        $cols = array_map('strval', $INPUT->post->arr('cols'));
        $grant = $INPUT->post->arr('grant');
        $changed = 0;
        foreach ($users as $user) {
            $wanted = array_map('strval', array_keys((array)($grant[$user] ?? [])));
            $res = $am->setGroups($user, $cols, $wanted);
            if ($res && ($res['added'] || $res['removed'])) {
                $changed++;
                $this->auditAccess($user, $res['added'], $res['removed']);
            }
        }
        msg($changed ? sprintf($this->getLang('access_saved'), $changed) : $this->getLang('access_nochange'), $changed ? 1 : 0);
        $this->redirect(array_filter(['tab' => 'access', 'for' => $INPUT->post->str('for'), 'q' => $INPUT->post->str('q'),
            'scope' => $INPUT->post->str('scope'), 'p' => (string)$INPUT->post->int('p')], 'strlen'));
    }

    /**
     * Add or remove one app group for a pasted list of usernames.
     */
    protected function saveAccessBulk(): void
    {
        global $INPUT;
        $am = $this->accessManager();
        if (!$am->canEdit()) throw new RuntimeException($this->getLang('access_readonly'));

        $group = trim($INPUT->post->str('group'));
        if ($group === '__new') $group = trim($INPUT->post->str('new_group'));
        if (!$am->isAppGroup($group)) {
            msg(sprintf($this->getLang('bulk_bad_group'), hsc($group), hsc($this->helper->getGroupsClaimPrefix())), -1);
            $this->redirect(array_filter(['tab' => 'access', 'for' => $INPUT->post->str('for')], 'strlen'));
        }
        $add = $INPUT->post->str('op') !== 'remove';
        $users = AccessPolicy::splitList($INPUT->post->str('users'));
        if (!$users) {
            msg($this->getLang('bulk_no_users'), -1);
            $this->redirect(array_filter(['tab' => 'access', 'for' => $INPUT->post->str('for')], 'strlen'));
        }
        $res = $am->bulk($users, $group, $add);
        foreach ($res['changed'] as $u) $this->auditAccess($u, $add ? [$group] : [], $add ? [] : [$group]);

        msg(sprintf($this->getLang($add ? 'bulk_added' : 'bulk_removed'), count($res['changed']), hsc($group)), 1);
        if ($res['unchanged']) {
            msg(sprintf($this->getLang($add ? 'bulk_already' : 'bulk_notin'), count($res['unchanged'])), 0);
        }
        if ($res['unknown']) {
            msg(sprintf($this->getLang('bulk_unknown'), hsc(implode(', ', $res['unknown']))), 2);
        }
        $this->redirect(array_filter(['tab' => 'access', 'for' => $INPUT->post->str('for')], 'strlen'));
    }

    protected function auditAccess(string $user, array $added, array $removed): void
    {
        global $INPUT;
        $parts = [];
        if ($added) $parts[] = 'added ' . implode(', ', $added);
        if ($removed) $parts[] = 'removed ' . implode(', ', $removed);
        $this->helper->audit('access', [
            'user'   => $user,
            'detail' => implode('; ', $parts) . ' by ' . $INPUT->server->str('REMOTE_USER'),
        ]);
    }

    /**
     * Friendly warnings about who can actually sign in.
     *
     * @return string[]
     */
    protected function accessWarnings(array $app): array
    {
        /** @var \dokuwiki\Extension\AuthPlugin $auth */
        global $auth;
        if (!$app['allowed_groups'] && !$app['extra_users']) return [$this->getLang('warn_nobody')];
        $out = [];
        $groups = $this->helper->getWikiGroups();
        if ($groups !== null) {
            foreach (array_diff($app['allowed_groups'], $groups) as $g) {
                $out[] = sprintf($this->getLang('warn_empty_group'), hsc($g),
                    $this->url(['tab' => 'access']));
            }
        }
        foreach ($app['extra_users'] as $u) {
            if (!$auth->getUserData($u)) $out[] = sprintf($this->getLang('warn_no_user'), hsc($u));
        }
        return $out;
    }

    /**
     * Keep a new secret in the session until the next page view shows it (once).
     */
    protected function stashSecret(string $id, string $secret): void
    {
        $this->writeSession(static function () use ($id, $secret) {
            $_SESSION[DOKU_COOKIE]['oidcprovider_reveal'] = ['id' => $id, 'secret' => $secret];
        });
    }

    /**
     * DokuWiki closes the session before admin pages run; reopen it briefly to change it.
     */
    protected function writeSession(callable $change): void
    {
        if (headers_sent()) return;
        @session_start();
        $change();
        session_write_close();
    }

    /**
     * Redirect back to a view of this page (POST → redirect → GET).
     */
    protected function redirect(array $params = []): void
    {
        send_redirect($this->url($params, '&'));
    }

    protected function url(array $params = [], string $sep = '&amp;'): string
    {
        global $ID;
        $params = array_filter($params, static fn($v) => $v !== '' && $v !== null && $v !== 0);
        return wl($ID, ['do' => 'admin', 'page' => 'oidcprovider'] + $params, $sep === '&', $sep);
    }

    protected function accessManager(): AccessManager
    {
        global $auth;
        return new AccessManager($auth, $this->helper->getGroupsClaimPrefix());
    }

    // ══ page frame ════════════════════════════════════════════════════════════

    /** @inheritdoc */
    public function html()
    {
        global $INPUT;
        $ready = $this->helper->getDataDir() !== null;
        $app = $this->form['id'] ?? $INPUT->str('app');
        $tab = $INPUT->str('tab', 'overview');
        if (!in_array($tab, self::TABS, true)) $tab = 'overview';
        if ($ready && ($this->form !== null || $app !== '')) $tab = 'apps';
        if (!$ready) $tab = 'setup';

        $checks = $this->quickChecks();
        $problems = count(array_filter($checks, static fn($c) => $c[1] === 'fail'));
        $warnings = count(array_filter($checks, static fn($c) => $c[1] === 'warn'));

        echo '<div class="plugin_oidcprovider">';
        echo '<header class="oidc-head"><div>';
        echo '<h1>' . hsc($this->getLang('menu')) . '</h1>';
        echo '<p class="oidc-sub">' . hsc($this->getLang('issuer_label')) . ' <code>' . hsc($this->helper->getIssuer()) . '</code></p>';
        echo '</div>';
        if ($problems) {
            echo '<a class="oidc-health oidc-health-fail" href="' . $this->url(['tab' => 'setup']) . '">'
                . sprintf(hsc($this->getLang($problems === 1 ? 'health_problem' : 'health_problems')), $problems) . '</a>';
        } elseif ($warnings) {
            echo '<a class="oidc-health oidc-health-warn" href="' . $this->url(['tab' => 'setup']) . '">'
                . sprintf(hsc($this->getLang($warnings === 1 ? 'health_warning' : 'health_warnings')), $warnings) . '</a>';
        } else {
            echo '<span class="oidc-health oidc-health-ok">' . hsc($this->getLang('health_ok')) . '</span>';
        }
        echo '</header>';

        echo '<nav class="oidc-tabs" aria-label="' . hsc($this->getLang('menu')) . '">';
        foreach (self::TABS as $t) {
            $current = $t === $tab ? ' aria-current="page" class="oidc-tab-on"' : '';
            echo '<a href="' . $this->url(['tab' => $t]) . '"' . $current . '>' . hsc($this->getLang('tab_' . $t)) . '</a>';
        }
        echo '</nav>';

        echo '<div class="oidc-body">';
        if ($tab === 'apps' && ($this->form !== null || $app !== '')) {
            $this->htmlApp($this->form !== null && $app === '' ? 'new' : $app);
        } else {
            $this->{'tab' . ucfirst($tab)}($checks);
        }
        echo '</div></div>';
    }

    // ══ Overview ══════════════════════════════════════════════════════════════

    protected function tabOverview(array $checks): void
    {
        $failing = array_filter($checks, static fn($c) => $c[1] !== 'ok');
        if ($failing) {
            $tone = array_filter($failing, static fn($c) => $c[1] === 'fail') ? 'fail' : 'warn';
            echo '<div class="oidc-callout oidc-callout-' . $tone . '"><b>' . hsc($this->getLang('needs_attention')) . '</b><ul>';
            foreach ($failing as [$label, , $text]) echo '<li><b>' . hsc($label) . ':</b> ' . $text . '</li>';
            echo '</ul><a href="' . $this->url(['tab' => 'setup']) . '">' . hsc($this->getLang('go_setup')) . ' →</a></div>';
        }

        $apps = $this->helper->getClientStore()->all();
        $events = $this->helper->getAuditLog()->since(time() - 86400 * 400);
        $m = Metrics::compute($events, $apps);

        echo '<div class="oidc-cards">';
        foreach ([
            ['signins_today', $m['signins_today'], ''],
            ['signins_7d', $m['signins_7d'], ''],
            ['signins_30d', $m['signins_30d'], ''],
            ['people_30d', $m['people_30d'], ''],
            ['denied_30d', $m['denied_30d'], $m['denied_30d'] ? 'warn' : ''],
        ] as [$key, $n, $tone]) {
            echo '<div class="oidc-card oidc-stat' . ($tone ? " oidc-stat-$tone" : '') . '">'
                . '<span class="oidc-stat-n">' . number_format($n) . '</span>'
                . '<span class="oidc-stat-l">' . hsc($this->getLang('m_' . $key)) . '</span></div>';
        }
        echo '</div>';

        echo '<section class="oidc-card oidc-panel"><h2>' . hsc($this->getLang('m_chart')) . '</h2>' . $this->chart($m['days']) . '</section>';

        echo '<div class="oidc-grid2">';
        echo '<section class="oidc-card oidc-panel"><h2>' . hsc($this->getLang('m_by_app')) . '</h2>';
        if (!$m['apps']) {
            echo '<p class="oidc-muted">' . hsc($this->getLang('apps_none')) . ' <a href="' . $this->url(['app' => 'new']) . '">'
                . hsc($this->getLang('app_add')) . '</a></p>';
        } else {
            echo '<table class="oidc-table"><thead><tr><th>' . hsc($this->getLang('f_name')) . '</th>'
                . '<th class="oidc-num">' . hsc($this->getLang('m_col_signins')) . '</th>'
                . '<th class="oidc-num">' . hsc($this->getLang('m_col_people')) . '</th>'
                . '<th class="oidc-num">' . hsc($this->getLang('m_col_refused')) . '</th>'
                . '<th>' . hsc($this->getLang('m_col_last')) . '</th></tr></thead><tbody>';
            foreach ($m['apps'] as $id => $a) {
                echo '<tr><td><a href="' . $this->url(['app' => $id]) . '">' . hsc($a['name']) . '</a></td>'
                    . '<td class="oidc-num">' . $a['signins'] . '</td><td class="oidc-num">' . $a['people'] . '</td>'
                    . '<td class="oidc-num">' . ($a['denied'] ? '<span class="oidc-t-warn">' . $a['denied'] . '</span>' : '0') . '</td>'
                    . '<td class="oidc-muted">' . ($a['last'] ? $this->ago($a['last']) : '—') . '</td></tr>';
            }
            echo '</tbody></table>';
        }
        echo '</section>';

        echo '<section class="oidc-card oidc-panel"><h2>' . hsc($this->getLang('m_top_people')) . '</h2>';
        if (!$m['top_people']) {
            echo '<p class="oidc-muted">' . hsc($this->getLang('audit_none')) . '</p>';
        } else {
            $max = max($m['top_people']);
            echo '<ul class="oidc-bars">';
            foreach ($m['top_people'] as $user => $n) {
                echo '<li><span class="oidc-bars-l">' . hsc((string)$user) . '</span>'
                    . '<span class="oidc-bars-b"><i style="width:' . round(100 * $n / $max) . '%"></i></span>'
                    . '<span class="oidc-bars-n">' . $n . '</span></li>';
            }
            echo '</ul>';
        }
        echo '</section></div>';

        echo '<section class="oidc-card oidc-panel"><div class="oidc-panel-head"><h2>' . hsc($this->getLang('m_latest')) . '</h2>'
            . '<a href="' . $this->url(['tab' => 'activity']) . '">' . hsc($this->getLang('m_all_activity')) . ' →</a></div>';
        $this->eventTable(array_slice($events, 0, 8), $apps, true);
        echo '</section>';
    }

    /**
     * Bar chart of sign-ins (and refusals) per day, as inline SVG.
     *
     * @param array<string,array{signin:int,denied:int}> $days
     */
    protected function chart(array $days): string
    {
        $max = 1;
        foreach ($days as $d) $max = max($max, $d['signin'] + $d['denied']);
        $top = $max <= 4 ? 4 : (int)ceil($max / 4) * 4;
        $w = 40;
        $h = 150;
        $n = count($days);
        $width = $n * $w + 34;
        $svg = '<svg class="oidc-chart" viewBox="0 0 ' . $width . ' ' . ($h + 28) . '" role="img" aria-label="'
            . hsc($this->getLang('m_chart')) . '">';
        foreach ([0, 0.5, 1] as $f) {
            $y = round($h - $f * $h) + 4;
            $svg .= '<line class="oidc-chart-grid" x1="30" x2="' . $width . '" y1="' . $y . '" y2="' . $y . '"/>'
                . '<text class="oidc-chart-axis" x="26" y="' . ($y + 4) . '" text-anchor="end">' . round($f * $top) . '</text>';
        }
        $i = 0;
        foreach ($days as $date => $d) {
            $x = 34 + $i * $w;
            $bw = $w - 10;
            $hs = $d['signin'] / $top * $h;
            $hd = $d['denied'] / $top * $h;
            $label = date('j M', strtotime($date));
            $svg .= '<g><title>' . hsc(sprintf($this->getLang('m_tip'), $label, $d['signin'], $d['denied'])) . '</title>'
                . '<rect class="oidc-chart-hit" x="' . $x . '" y="4" width="' . $bw . '" height="' . $h . '"/>';
            if ($hs > 0) {
                $svg .= '<rect class="oidc-chart-ok" x="' . $x . '" y="' . round($h - $hs + 4, 1) . '" width="' . $bw
                    . '" height="' . round($hs, 1) . '" rx="2"/>';
            }
            if ($hd > 0) {
                $svg .= '<rect class="oidc-chart-bad" x="' . $x . '" y="' . round($h - $hs - $hd + 4, 1) . '" width="' . $bw
                    . '" height="' . round($hd, 1) . '" rx="2"/>';
            }
            $svg .= '</g>';
            if (($i % 7 === 0 && $n - 1 - $i >= 4) || $i === $n - 1) {
                $svg .= '<text class="oidc-chart-axis" x="' . ($x + $bw / 2) . '" y="' . ($h + 24)
                    . '" text-anchor="middle">' . hsc($label) . '</text>';
            }
            $i++;
        }
        $svg .= '</svg>';
        return $svg . '<p class="oidc-legend"><span class="oidc-key oidc-key-ok"></span>' . hsc($this->getLang('m_legend_signins'))
            . '<span class="oidc-key oidc-key-bad"></span>' . hsc($this->getLang('m_legend_refused')) . '</p>';
    }

    // ══ Apps ══════════════════════════════════════════════════════════════════

    protected function tabApps(array $checks): void
    {
        $apps = $this->helper->getClientStore()->all();
        $m = Metrics::compute($this->helper->getAuditLog()->since(time() - 86400 * 400), $apps);

        echo '<div class="oidc-toolbar"><p class="oidc-muted">' . hsc($this->getLang('apps_intro')) . '</p>'
            . '<a class="oidc-btn oidc-btn-primary" href="' . $this->url(['app' => 'new']) . '">+ ' . hsc($this->getLang('app_add')) . '</a></div>';

        if (!$apps) {
            echo '<div class="oidc-card oidc-empty"><p><b>' . hsc($this->getLang('apps_none')) . '</b></p><p class="oidc-muted">'
                . hsc($this->getLang('apps_none_hint')) . '</p></div>';
            return;
        }
        echo '<div class="oidc-appgrid">';
        foreach ($apps as $id => $app) {
            $st = $m['apps'][$id] ?? ['signins' => 0, 'people' => 0, 'last' => null];
            echo '<a class="oidc-card oidc-app' . (empty($app['enabled']) ? ' oidc-app-off' : '') . '" href="' . $this->url(['app' => $id]) . '">';
            echo '<span class="oidc-app-top"><b>' . hsc($app['name']) . '</b>'
                . (empty($app['enabled'])
                    ? '<span class="oidc-badge oidc-badge-fail">' . hsc($this->getLang('disabled')) . '</span>'
                    : '<span class="oidc-badge">' . hsc($this->getLang('type_' . $app['type'] . '_short')) . '</span>')
                . '</span>';
            echo '<span class="oidc-app-host">' . hsc(implode(', ', array_unique(array_map(
                    static fn($u) => (string)(parse_url($u, PHP_URL_HOST) ?: $u), $app['redirect_uris'])))) . '</span>';
            echo '<span class="oidc-app-who">' . $this->whoChips($app) . '</span>';
            if (!empty($app['consent'])) echo '<span class="oidc-app-host">' . hsc($this->getLang('asks_approval')) . '</span>';
            echo '<span class="oidc-app-stats">' . sprintf(hsc($this->getLang('app_card_stats')), $st['signins'], $st['people'])
                . ' · ' . hsc($this->getLang('m_col_last')) . ' ' . ($st['last'] ? $this->ago($st['last']) : '—') . '</span>';
            echo '</a>';
        }
        echo '</div>';
    }

    protected function whoChips(array $app): string
    {
        $chips = [];
        foreach ($app['allowed_groups'] as $g) $chips[] = '<span class="oidc-chip">' . hsc($g) . '</span>';
        foreach ($app['extra_users'] as $u) $chips[] = '<span class="oidc-chip oidc-chip-user">' . hsc($u) . '</span>';
        return $chips ? implode(' ', $chips) : '<em class="oidc-t-warn">' . hsc($this->getLang('who_nobody')) . '</em>';
    }

    /**
     * Add/edit view for one app.
     */
    protected function htmlApp(string $id): void
    {
        $store = $this->helper->getClientStore();
        $isNew = $id === 'new' || $id === '';
        $saved = $isNew ? null : $store->get($id);
        echo '<p class="oidc-back"><a href="' . $this->url(['tab' => 'apps']) . '">← ' . hsc($this->getLang('back_apps')) . '</a></p>';
        if (!$isNew && $saved === null) {
            echo '<div class="oidc-card oidc-empty"><p>' . hsc($this->getLang('app_unknown')) . '</p></div>';
            return;
        }
        $app = ($this->form ?? $saved ?? []) + [
                'name' => '', 'type' => AccessPolicy::TYPE_CONFIDENTIAL, 'redirect_uris' => [],
                'post_logout_redirect_uris' => [], 'allowed_groups' => [], 'extra_users' => [],
                'groups_claim' => AccessPolicy::CLAIM_PREFIX, 'consent' => $isNew,
            ];

        echo '<div class="oidc-apphead"><h2>' . hsc($isNew ? $this->getLang('app_add') : $saved['name']) . '</h2>';
        if ($saved) {
            echo '<span class="oidc-badge">' . hsc($this->getLang('type_' . $saved['type'] . '_short')) . '</span>'
                . (empty($saved['enabled'])
                    ? '<span class="oidc-badge oidc-badge-fail">' . hsc($this->getLang('disabled')) . '</span>'
                    : '<span class="oidc-badge oidc-badge-ok">' . hsc($this->getLang('enabled')) . '</span>');
        }
        echo '</div>';
        if ($isNew) echo '<p class="oidc-muted">' . hsc($this->getLang('app_new_intro')) . '</p>';

        if ($saved && $this->reveal && $this->reveal['id'] === $id) {
            echo '<div class="oidc-reveal"><p><b>' . hsc($this->getLang('secret_once')) . '</b></p>'
                . '<div class="oidc-copyrow"><input type="text" readonly id="oidc-secret" value="' . hsc($this->reveal['secret']) . '"'
                . ' aria-label="' . hsc($this->getLang('client_secret')) . '">'
                . '<button type="button" class="oidc-btn" data-oidc-copy="oidc-secret">' . hsc($this->getLang('copy')) . '</button></div></div>';
        }
        if ($saved && empty($saved['enabled'])) {
            echo '<div class="oidc-callout oidc-callout-fail">' . hsc($this->getLang('app_is_disabled')) . '</div>';
        }

        if ($saved) $this->htmlAppSettingsBox($id, $saved);
        $this->htmlAppForm($isNew ? '' : $id, $app);
        if ($saved) $this->htmlAppPeople($id, $saved);
        if ($saved) $this->htmlAppManage($id, $saved);
    }

    /**
     * Everyone who can sign in to the app with their subject IDs, so accounts the app already has
     * can be paired up in the app itself (e.g. BookStack's "External Authentication ID" field).
     */
    protected function htmlAppPeople(string $id, array $app): void
    {
        /** @var \dokuwiki\Extension\AuthPlugin $auth */
        global $auth;
        if (!$auth || !$auth->canDo('getUsers')) return;

        $check = ['enabled' => true] + $app;   // list people even while the app is switched off
        $people = [];
        foreach ($auth->retrieveUsers(0, 0) as $user => $info) {
            if (AccessPolicy::canSignIn($check, (string)$user, (array)($info['grps'] ?? []))) $people[(string)$user] = $info;
        }
        uksort($people, 'strnatcasecmp');

        echo '<details class="oidc-card oidc-panel oidc-people"><summary><h3>' . hsc($this->getLang('people_title')) . '</h3>'
            . '<span class="oidc-badge">' . count($people) . '</span></summary>'
            . '<p class="oidc-muted">' . hsc($this->getLang('people_intro')) . '</p>';
        if (!$people) {
            echo '<p class="oidc-t-warn">' . hsc($this->getLang('people_none')) . '</p></details>';
            return;
        }
        $subs = $this->helper->getSubjectStore()->forUsers(array_keys($people));

        echo '<div class="oidc-scroll"><table class="oidc-table"><thead><tr><th>' . hsc($this->getLang('col_user')) . '</th><th>'
            . hsc($this->getLang('col_name')) . '</th><th>' . hsc($this->getLang('col_email')) . '</th><th>'
            . hsc($this->getLang('col_sub')) . '</th></tr></thead><tbody>';
        $csv = "username,name,email,sub\n";
        $n = 0;
        foreach ($people as $user => $info) {
            $mail = (string)($info['mail'] ?? '');
            $cell = 'oidc-sub-' . (++$n);
            echo '<tr><td>' . hsc($user) . '</td><td>' . hsc($info['name'] ?? '') . '</td><td>' . hsc($mail) . '</td><td class="oidc-subcell"><code id="'
                . $cell . '">' . hsc($subs[$user]) . '</code> <button type="button" class="oidc-btn oidc-btn-small" data-oidc-copy="' . $cell . '">'
                . hsc($this->getLang('copy')) . '</button></td></tr>';
            $csv .= implode(',', array_map([$this, 'csvField'], [$user, (string)($info['name'] ?? ''), $mail, $subs[$user]])) . "\n";
        }
        echo '</tbody></table></div>';

        echo '<div class="oidc-panel-head"><h4>' . hsc($this->getLang('people_csv')) . '</h4>'
            . '<button type="button" class="oidc-btn oidc-btn-small" data-oidc-copy="oidc-people-csv">' . hsc($this->getLang('copy')) . '</button></div>'
            . '<pre class="oidc-settings" id="oidc-people-csv">' . hsc($csv) . '</pre>';
        echo '</details>';
    }

    protected function csvField(string $v): string
    {
        if (preg_match('/^[=+\-@\t\r]/', $v)) $v = "'" . $v;   // keep spreadsheets from treating it as a formula
        return preg_match('/[",\r\n]/', $v) ? '"' . str_replace('"', '""', $v) . '"' : $v;
    }

    /**
     * Copy-paste block of everything the app's developer needs.
     */
    protected function htmlAppSettingsBox(string $id, array $app): void
    {
        $issuer = $this->helper->getIssuer();
        $confidential = $app['type'] === AccessPolicy::TYPE_CONFIDENTIAL;
        $pad = "\n" . str_repeat(' ', 21);
        $lines = [
            'Issuer'              => $issuer,
            'Discovery URL'       => "$issuer/.well-known/openid-configuration",
            'Client ID'           => $id,
            'Client secret'       => $confidential ? $this->getLang('secret_hidden') : $this->getLang('secret_none'),
            'Token endpoint auth' => $confidential ? 'client_secret_basic (or client_secret_post)' : 'none',
            'Redirect URI(s)'     => implode($pad, $app['redirect_uris']),
            'Sign-out URL'        => "$issuer/logout",
            'Sign-out return'     => ($app['post_logout_redirect_uris'] ?? [])
                ? implode($pad, $app['post_logout_redirect_uris']) : '(none registered)',
            'Scopes'              => 'openid profile email groups (+ offline_access for a refresh token)',
            'PKCE'                => 'required, S256',
            'ID token signing'    => 'RS256 (keys from the discovery jwks_uri)',
        ];
        echo '<section class="oidc-card oidc-panel"><div class="oidc-panel-head"><h3>' . hsc($this->getLang('settings_box')) . '</h3>'
            . '<button type="button" class="oidc-btn oidc-btn-small" data-oidc-copy="oidc-settings">' . hsc($this->getLang('copy')) . '</button></div>'
            . '<p class="oidc-muted">' . hsc($this->getLang('settings_box_intro')) . '</p><pre class="oidc-settings" id="oidc-settings">';
        foreach ($lines as $k => $v) echo hsc(str_pad($k . ':', 21) . $v) . "\n";
        echo '</pre></section>';
    }

    protected function htmlAppForm(string $id, array $app): void
    {
        $groups = (array)$this->helper->getWikiGroups();
        $prefix = $this->helper->getGroupsClaimPrefix();

        echo '<form method="post" action="' . $this->url($id === '' ? ['app' => 'new'] : ['app' => $id]) . '" class="oidc-card oidc-panel oidc-form">';
        echo $this->hidden('save_app', ['app' => $id]);

        // ── the app ──
        echo '<div class="oidc-fsec"><div class="oidc-fsec-head"><h3>' . hsc($this->getLang('sec_app')) . '</h3>'
            . '<p>' . hsc($this->getLang('sec_app_hint')) . '</p></div><div class="oidc-fsec-body">';
        echo '<div class="oidc-field"><label for="oidc-name">' . hsc($this->getLang('f_name')) . '</label>'
            . '<input id="oidc-name" type="text" name="name" required maxlength="80" placeholder="My App" value="' . hsc($app['name']) . '"></div>';
        echo '<fieldset class="oidc-field"><legend>' . hsc($this->getLang('f_type')) . '</legend><div class="oidc-choice">';
        foreach ([AccessPolicy::TYPE_CONFIDENTIAL, AccessPolicy::TYPE_PUBLIC] as $t) {
            echo '<label class="oidc-option"><input type="radio" name="type" value="' . $t . '"'
                . ($app['type'] === $t ? ' checked' : '') . '><span><b>' . hsc($this->getLang('type_' . $t)) . '</b>'
                . '<small>' . hsc($this->getLang('type_' . $t . '_hint')) . '</small></span></label>';
        }
        echo '</div></fieldset></div></div>';

        // ── addresses ──
        echo '<div class="oidc-fsec"><div class="oidc-fsec-head"><h3>' . hsc($this->getLang('sec_urls')) . '</h3>'
            . '<p>' . hsc($this->getLang('sec_urls_hint')) . '</p></div><div class="oidc-fsec-body">';
        echo '<div class="oidc-field"><label for="oidc-redirects">' . hsc($this->getLang('f_redirects')) . '</label>'
            . '<textarea id="oidc-redirects" name="redirect_uris" rows="3" required placeholder="https://app.example.com/auth/callback'
            . "\n" . 'http://localhost:3000/auth/callback">' . hsc(implode("\n", $app['redirect_uris'])) . '</textarea>'
            . '<small>' . hsc($this->getLang('f_redirects_hint')) . '</small></div>';
        echo '<div class="oidc-field"><label for="oidc-logout">' . hsc($this->getLang('f_logout_uris'))
            . ' <span class="oidc-opt">' . hsc($this->getLang('optional')) . '</span></label>'
            . '<textarea id="oidc-logout" name="post_logout_redirect_uris" rows="2" placeholder="https://app.example.com/">'
            . hsc(implode("\n", (array)$app['post_logout_redirect_uris'])) . '</textarea>'
            . '<small>' . hsc($this->getLang('f_logout_uris_hint')) . '</small></div>';
        echo '</div></div>';

        // ── who can sign in ──
        echo '<div class="oidc-fsec"><div class="oidc-fsec-head"><h3>' . hsc($this->getLang('sec_access')) . '</h3>'
            . '<p>' . hsc($this->getLang('sec_access_hint')) . '</p></div><div class="oidc-fsec-body">';
        echo '<div class="oidc-field"><label for="oidc-groups">' . hsc($this->getLang('f_groups')) . '</label>'
            . '<div class="oidc-inputrow"><input id="oidc-groups" type="text" name="allowed_groups" placeholder="'
            . hsc($prefix) . 'example, ' . hsc($prefix) . 'example_admin" value="' . hsc(implode(', ', $app['allowed_groups'])) . '"'
            . ($groups ? ' list="oidc-grouplist"' : '') . '>'
            . '<button type="button" class="oidc-btn" data-oidc-suggest="oidc-groups" data-oidc-from="oidc-name" data-oidc-prefix="'
            . hsc($prefix) . '">' . hsc($this->getLang('f_groups_suggest')) . '</button></div>'
            . '<small>' . sprintf(hsc($this->getLang('f_groups_hint')), hsc($prefix)) . '</small>';
        if ($groups) {
            echo '<datalist id="oidc-grouplist">';
            foreach ($groups as $g) echo '<option value="' . hsc($g) . '">';
            echo '</datalist><small>' . hsc($this->getLang('f_groups_existing')) . ' '
                . implode(' ', array_map(static fn($g) => '<button type="button" class="oidc-chip oidc-chip-btn" data-oidc-addgroup="'
                    . hsc($g) . '" data-oidc-target="oidc-groups">' . hsc($g) . '</button>', $groups)) . '</small>';
        }
        echo '</div>';
        echo '<div class="oidc-field"><label for="oidc-users">' . hsc($this->getLang('f_users'))
            . ' <span class="oidc-opt">' . hsc($this->getLang('optional')) . '</span></label>'
            . '<input id="oidc-users" type="text" name="extra_users" value="' . hsc(implode(', ', $app['extra_users'])) . '">'
            . '<small>' . hsc($this->getLang('f_users_hint')) . '</small></div>';
        echo '<div class="oidc-field"><label for="oidc-claim">' . hsc($this->getLang('f_claim')) . '</label><select id="oidc-claim" name="groups_claim">';
        foreach ([
            AccessPolicy::CLAIM_PREFIX => sprintf($this->getLang('claim_prefix'), $prefix),
            AccessPolicy::CLAIM_ALL    => $this->getLang('claim_all'),
            AccessPolicy::CLAIM_NONE   => $this->getLang('claim_none'),
        ] as $v => $label) {
            echo '<option value="' . $v . '"' . ($app['groups_claim'] === $v ? ' selected' : '') . '>' . hsc($label) . '</option>';
        }
        echo '</select><small>' . hsc($this->getLang('f_claim_hint')) . '</small></div>';
        echo '<div class="oidc-field"><label class="oidc-check"><input type="checkbox" name="consent" value="1"'
            . (!empty($app['consent']) ? ' checked' : '') . '> ' . hsc($this->getLang('f_consent')) . '</label>'
            . '<small>' . hsc($this->getLang('f_consent_hint')) . '</small></div>';
        echo '<div class="oidc-field" data-oidc-confidential-only><label class="oidc-check"><input type="checkbox" name="pkce" value="1"'
            . (empty($app['pkce_optional']) ? ' checked' : '') . '> ' . hsc($this->getLang('f_pkce')) . '</label>'
            . '<small>' . hsc($this->getLang('f_pkce_hint')) . '</small></div>';
        echo '</div></div>';

        echo '<div class="oidc-actions"><button type="submit" class="oidc-btn oidc-btn-primary">'
            . hsc($this->getLang($id === '' ? 'app_create' : 'app_save')) . '</button>'
            . '<a class="oidc-btn" href="' . $this->url(['tab' => 'apps']) . '">' . hsc($this->getLang('cancel')) . '</a></div>';
        echo '</form>';
    }

    /**
     * Enable/disable, new secret, delete.
     */
    protected function htmlAppManage(string $id, array $app): void
    {
        echo '<section class="oidc-card oidc-panel oidc-manage"><h3>' . hsc($this->getLang('app_manage')) . '</h3>';

        $enabled = !empty($app['enabled']);
        echo '<form method="post" action="' . $this->url(['app' => $id]) . '" class="oidc-manage-row">'
            . $this->hidden('toggle_app', ['app' => $id, 'enable' => $enabled ? '0' : '1'])
            . '<div><b>' . hsc($this->getLang($enabled ? 'app_disable' : 'app_enable')) . '</b>'
            . '<small>' . hsc($this->getLang($enabled ? 'app_disable_hint' : 'app_enable_hint')) . '</small></div>'
            . '<button type="submit" class="oidc-btn">' . hsc($this->getLang($enabled ? 'app_disable' : 'app_enable')) . '</button></form>';

        if ($app['type'] === AccessPolicy::TYPE_CONFIDENTIAL) {
            $created = isset($app['secret_created']) ? dformat($app['secret_created']) : '?';
            echo '<form method="post" action="' . $this->url(['app' => $id]) . '" class="oidc-manage-row">'
                . $this->hidden('new_secret', ['app' => $id])
                . '<div><b>' . hsc($this->getLang('secret_new')) . '</b><small>' . sprintf(hsc($this->getLang('secret_created')), hsc($created))
                . '</small><label class="oidc-confirm"><input type="checkbox" name="confirm" value="1"> '
                . hsc($this->getLang('secret_confirm')) . '</label></div>'
                . '<button type="submit" class="oidc-btn">' . hsc($this->getLang('secret_new')) . '</button></form>';
        }

        if (!empty($app['consent'])) {
            $n = $this->helper->getConsentStore()->countForApp($id);
            echo '<form method="post" action="' . $this->url(['app' => $id]) . '" class="oidc-manage-row">'
                . $this->hidden('forget_consents', ['app' => $id])
                . '<div><b>' . hsc($this->getLang('consents_title')) . '</b><small>'
                . sprintf(hsc($this->getLang('consents_count')), $n) . '</small></div>'
                . '<button type="submit" class="oidc-btn"' . ($n ? '' : ' disabled') . '>' . hsc($this->getLang('consents_forget'))
                . '</button></form>';
        }

        echo '<form method="post" action="' . $this->url(['app' => $id]) . '" class="oidc-manage-row oidc-danger">'
            . $this->hidden('delete_app', ['app' => $id])
            . '<div><b>' . hsc($this->getLang('app_delete')) . '</b><label class="oidc-confirm"><input type="checkbox" name="confirm" value="1"> '
            . hsc($this->getLang('delete_confirm')) . '</label></div>'
            . '<button type="submit" class="oidc-btn oidc-btn-danger">' . hsc($this->getLang('app_delete')) . '</button></form>';
        echo '</section>';
    }

    // ══ Access ════════════════════════════════════════════════════════════════

    protected function tabAccess(array $checks): void
    {
        global $INPUT;
        $am = $this->accessManager();
        if (!$am->canList()) {
            echo '<div class="oidc-callout oidc-callout-warn">' . hsc($this->getLang('access_cannot_list')) . '</div>';
            return;
        }
        $editable = $am->canEdit();
        $apps = $this->helper->getClientStore()->all();
        $cols = $am->columns($this->helper->getWikiGroups(), $apps);
        $prefix = $this->helper->getGroupsClaimPrefix();

        // which app's groups to show: one app (default: the first) or everything
        $views = $this->accessViews($apps, $cols, $am);
        $for = $INPUT->str('for');
        if (!isset($views[$for])) $for = (string)array_key_first($views);
        $view = $views[$for];
        $viewGroups = array_keys($view['cols']);

        $q = trim($INPUT->str('q'));
        $scope = in_array($INPUT->str('scope'), ['with', 'all', 'without'], true) ? $INPUT->str('scope') : 'with';
        if ($q !== '') $scope = 'all';   // a search looks through everyone, so new people can be added
        $page = max(1, $INPUT->int('p', 1));
        $list = $am->listUsers($q, $scope, $page, self::PER_PAGE_PEOPLE, $view['groups']);
        $pages = max(1, (int)ceil($list['total'] / self::PER_PAGE_PEOPLE));
        $keep = ['tab' => 'access', 'for' => $for, 'q' => $q, 'scope' => $scope === 'with' ? '' : $scope];

        echo '<p class="oidc-muted">' . ($prefix === '' ? hsc($this->getLang('access_no_prefix'))
            : sprintf(hsc($this->getLang('access_intro')), '<code>' . hsc($prefix) . '</code>')) . '</p>';
        if (!$editable) echo '<div class="oidc-callout oidc-callout-warn">' . hsc($this->getLang('access_readonly')) . '</div>';

        // app picker
        if (count($views) > 1) {
            echo '<nav class="oidc-appnav" aria-label="' . hsc($this->getLang('access_for')) . '">';
            foreach ($views as $key => $v) {
                echo '<a href="' . $this->url(['tab' => 'access', 'for' => $key]) . '"' . ($key === $for ? ' class="oidc-on" aria-current="page"' : '')
                    . '>' . hsc($v['name']) . ' <span class="oidc-count">' . $v['count'] . '</span></a>';
            }
            echo '</nav>';
        }

        // bulk tool
        if ($editable) {
            echo '<details class="oidc-card oidc-panel oidc-bulk"' . ($cols ? '' : ' open') . '><summary><b>' . hsc($this->getLang('bulk_title'))
                . '</b><span class="oidc-muted">' . hsc($this->getLang('bulk_summary')) . '</span></summary>';
            echo '<form method="post" action="' . $this->url(['tab' => 'access', 'for' => $for]) . '" class="oidc-form oidc-bulk-form">'
                . $this->hidden('access_bulk', ['for' => $for]);
            echo '<div class="oidc-field"><label for="oidc-bulk-users">' . hsc($this->getLang('bulk_users')) . '</label>'
                . '<textarea id="oidc-bulk-users" name="users" rows="5" placeholder="alice&#10;bob, carol"></textarea>'
                . '<small>' . hsc($this->getLang('bulk_users_hint')) . '</small></div>';
            echo '<div class="oidc-bulk-side"><div class="oidc-field"><label for="oidc-bulk-group">' . hsc($this->getLang('bulk_group')) . '</label>'
                . '<select id="oidc-bulk-group" name="group" data-oidc-newgroup="oidc-bulk-new">';
            $first = $viewGroups[0] ?? null;
            foreach ($cols as $g => $appNames) {
                echo '<option value="' . hsc($g) . '"' . ($g === $first ? ' selected' : '') . '>'
                    . hsc($g . ($appNames ? ' — ' . implode(', ', $appNames) : '')) . '</option>';
            }
            echo '<option value="__new"' . ($cols ? '' : ' selected') . '>' . hsc($this->getLang('bulk_new_group')) . '</option></select>'
                . '<input type="text" id="oidc-bulk-new" name="new_group" placeholder="' . hsc($prefix) . 'example"'
                . ($cols ? ' hidden' : '') . ' aria-label="' . hsc($this->getLang('bulk_new_group')) . '"></div>';
            echo '<div class="oidc-actions"><button type="submit" name="op" value="add" class="oidc-btn oidc-btn-primary">'
                . hsc($this->getLang('bulk_add')) . '</button><button type="submit" name="op" value="remove" class="oidc-btn">'
                . hsc($this->getLang('bulk_remove')) . '</button></div></div>';
            echo '</form></details>';
        }

        if (!$cols) {
            echo '<div class="oidc-card oidc-empty"><p><b>' . hsc($this->getLang('access_no_groups')) . '</b></p><p class="oidc-muted">'
                . ($prefix === '' ? hsc($this->getLang('access_no_prefix'))
                    : sprintf(hsc($this->getLang('access_no_groups_hint')), hsc($prefix))) . '</p></div>';
            return;
        }

        // filter
        echo '<form method="get" action="' . DOKU_SCRIPT . '" class="oidc-filter">'
            . '<input type="hidden" name="do" value="admin"><input type="hidden" name="page" value="oidcprovider">'
            . '<input type="hidden" name="tab" value="access"><input type="hidden" name="for" value="' . hsc($for) . '">'
            . '<input type="search" name="q" value="' . hsc($q) . '" placeholder="' . hsc($this->getLang('access_search')) . '"'
            . ' aria-label="' . hsc($this->getLang('access_search')) . '">'
            . '<select name="scope" aria-label="' . hsc($this->getLang('access_scope')) . '"' . ($q !== '' ? ' disabled' : '') . '>';
        foreach (['with', 'all', 'without'] as $sc) {
            echo '<option value="' . $sc . '"' . ($scope === $sc ? ' selected' : '') . '>' . hsc($this->getLang('scope_' . $sc)) . '</option>';
        }
        echo '</select><button type="submit" class="oidc-btn">' . hsc($this->getLang('access_filter')) . '</button>'
            . '<span class="oidc-muted">' . sprintf(hsc($this->getLang('access_count')), $list['total'])
            . ($q !== '' ? ' · ' . hsc($this->getLang('access_searching_all'))
                . ' <a href="' . $this->url(['tab' => 'access', 'for' => $for]) . '">' . hsc($this->getLang('access_clear')) . '</a>' : '')
            . '</span></form>';

        if (!$list['users']) {
            echo '<div class="oidc-card oidc-empty"><p>' . hsc($this->getLang($scope === 'with' ? 'access_none_with' : 'access_none_found')) . '</p>'
                . ($scope === 'with' ? '<p class="oidc-muted">' . hsc($this->getLang('access_none_with_hint')) . '</p>' : '') . '</div>';
            return;
        }

        // grid
        echo '<form method="post" action="' . $this->url(['tab' => 'access', 'for' => $for]) . '" class="oidc-grid-form" data-oidc-grid>';
        echo $this->hidden('access_save', ['for' => $for, 'q' => $q, 'scope' => $keep['scope'], 'p' => (string)$page]);
        foreach ($viewGroups as $g) echo '<input type="hidden" name="cols[]" value="' . hsc($g) . '">';
        echo '<div class="oidc-card oidc-gridwrap"><table class="oidc-table oidc-access"><thead>';

        // app names over their columns (when showing several apps)
        if (count($view['heads']) > 1) {
            echo '<tr class="oidc-approw"><th></th>';
            foreach ($view['heads'] as $h) echo '<th colspan="' . $h['span'] . '">' . hsc($h['name']) . '</th>';
            echo '</tr>';
        }
        echo '<tr><th>' . hsc($this->getLang('access_person')) . '</th>';
        $ci = 0;
        foreach ($view['cols'] as $g => $label) {
            $used = $cols[$g] ? implode(', ', $cols[$g]) : $this->getLang('access_unused');
            echo '<th class="oidc-gcol" title="' . hsc("$g — $used") . '"><span class="oidc-gname">'
                . ($label === '' ? '<em>' . hsc($this->getLang('access_base')) . '</em>' : hsc($label)) . '</span>'
                . '<small><code>' . hsc($g) . '</code></small>'
                . ($editable ? '<button type="button" class="oidc-linkbtn" data-oidc-col="' . $ci . '">' . hsc($this->getLang('access_toggle')) . '</button>' : '')
                . '</th>';
            $ci++;
        }
        echo '</tr></thead><tbody>';
        foreach ($list['users'] as $user => $info) {
            $groups = (array)($info['grps'] ?? []);
            echo '<tr><td class="oidc-person"><input type="hidden" name="users[]" value="' . hsc((string)$user) . '">'
                . '<b>' . hsc($info['name'] ?? (string)$user) . '</b><small>' . hsc((string)$user)
                . (!empty($info['mail']) ? ' · ' . hsc($info['mail']) : '') . '</small></td>';
            $ci = 0;
            foreach ($viewGroups as $g) {
                $on = in_array($g, $groups, true);
                echo '<td class="oidc-cell"><input type="checkbox" name="grant[' . hsc((string)$user) . '][' . hsc($g) . ']" value="1"'
                    . ($on ? ' checked' : '') . ($editable ? '' : ' disabled') . ' data-col="' . $ci . '"'
                    . ' aria-label="' . hsc("$user: $g") . '"></td>';
                $ci++;
            }
            echo '</tr>';
        }
        echo '</tbody></table></div>';

        if ($editable) {
            echo '<div class="oidc-savebar" data-oidc-savebar><span data-oidc-changes data-none="' . hsc($this->getLang('access_unchanged'))
                . '" data-some="' . hsc($this->getLang('access_changes')) . '">' . hsc($this->getLang('access_unchanged'))
                . '</span><button type="submit" class="oidc-btn oidc-btn-primary">' . hsc($this->getLang('access_save')) . '</button></div>';
        }
        echo '</form>';
        $this->pager($page, $pages, array_filter($keep, 'strlen'));
    }

    /**
     * The views on the Access tab: one per app (its groups, with short labels), then "All".
     *
     * @return array<string,array{name:string,cols:array<string,string>,groups:?array,heads:array,count:int}>
     */
    protected function accessViews(array $apps, array $cols, AccessManager $am): array
    {
        $views = [];
        $all = ['cols' => [], 'heads' => []];
        $seen = [];
        foreach ($apps as $id => $app) {
            $groups = array_values(array_filter($app['allowed_groups'], [$am, 'isAppGroup']));
            if (!$groups) continue;
            $labels = $am->shortLabels($groups);
            uksort($labels, static fn($a, $b) => [$labels[$a] !== '', $labels[$a]] <=> [$labels[$b] !== '', $labels[$b]]);
            $views[(string)$id] = ['name' => $app['name'], 'cols' => $labels, 'groups' => array_keys($labels),
                'heads' => [['name' => $app['name'], 'span' => count($labels)]], 'count' => $am->countWith(array_keys($labels))];

            $mine = array_diff_key($labels, $seen);   // a group shared by two apps shows once, under the first
            if ($mine) {
                $all['cols'] += $mine;
                $all['heads'][] = ['name' => $app['name'], 'span' => count($mine)];
                $seen += $mine;
            }
        }
        $other = array_diff_key($cols, $seen);
        if ($other) {
            foreach (array_keys($other) as $g) $all['cols'][$g] = $g;
            $all['heads'][] = ['name' => $this->getLang('access_other'), 'span' => count($other)];
        }
        if (count($views) !== 1 || $other) {
            $views['all'] = ['name' => $this->getLang('access_all_apps'), 'cols' => $all['cols'], 'groups' => null,
                'heads' => $all['heads'], 'count' => $am->countWith(null)];
        }
        return $views;
    }

    // ══ Activity ══════════════════════════════════════════════════════════════

    protected function tabActivity(array $checks): void
    {
        global $INPUT;
        $apps = $this->helper->getClientStore()->all();
        $ev = $INPUT->str('ev');
        $appF = $INPUT->str('fapp');
        $q = trim($INPUT->str('q'));
        $page = max(1, $INPUT->int('p', 1));

        $events = array_values(array_filter($this->helper->getAuditLog()->since(0), static function ($e) use ($ev, $appF, $q) {
            if ($ev !== '' && ($e['event'] ?? '') !== $ev) return false;
            if ($appF !== '' && ($e['client'] ?? '') !== $appF) return false;
            if ($q !== '' && stripos(($e['user'] ?? '') . ' ' . ($e['ip'] ?? '') . ' ' . ($e['detail'] ?? ''), $q) === false) return false;
            return true;
        }));
        $pages = max(1, (int)ceil(count($events) / self::PER_PAGE_EVENTS));

        echo '<form method="get" action="' . DOKU_SCRIPT . '" class="oidc-filter">'
            . '<input type="hidden" name="do" value="admin"><input type="hidden" name="page" value="oidcprovider">'
            . '<input type="hidden" name="tab" value="activity">'
            . '<select name="ev" aria-label="' . hsc($this->getLang('audit_event')) . '"><option value="">' . hsc($this->getLang('ev_all')) . '</option>';
        foreach (['signin', 'denied', 'signout', 'access', 'error'] as $e) {
            echo '<option value="' . $e . '"' . ($ev === $e ? ' selected' : '') . '>' . hsc($this->getLang('ev_' . $e)) . '</option>';
        }
        echo '</select><select name="fapp" aria-label="' . hsc($this->getLang('audit_app')) . '"><option value="">'
            . hsc($this->getLang('all_apps')) . '</option>';
        foreach ($apps as $id => $a) {
            echo '<option value="' . hsc($id) . '"' . ($appF === $id ? ' selected' : '') . '>' . hsc($a['name']) . '</option>';
        }
        echo '</select><input type="search" name="q" value="' . hsc($q) . '" placeholder="' . hsc($this->getLang('activity_search')) . '"'
            . ' aria-label="' . hsc($this->getLang('activity_search')) . '">'
            . '<button type="submit" class="oidc-btn">' . hsc($this->getLang('access_filter')) . '</button>'
            . '<span class="oidc-muted">' . sprintf(hsc($this->getLang('activity_count')), count($events)) . '</span></form>';

        echo '<section class="oidc-card oidc-panel">';
        $this->eventTable(array_slice($events, ($page - 1) * self::PER_PAGE_EVENTS, self::PER_PAGE_EVENTS), $apps, false);
        echo '</section>';
        $this->pager($page, $pages, ['tab' => 'activity', 'ev' => $ev, 'fapp' => $appF, 'q' => $q]);
    }

    protected function eventTable(array $events, array $apps, bool $compact): void
    {
        if (!$events) {
            echo '<p class="oidc-muted">' . hsc($this->getLang('audit_none')) . '</p>';
            return;
        }
        $tone = ['signin' => 'ok', 'signout' => 'neutral', 'access' => 'info', 'denied' => 'warn', 'error' => 'fail'];
        echo '<div class="oidc-scroll"><table class="oidc-table oidc-events"><thead><tr><th>' . hsc($this->getLang('audit_time')) . '</th>'
            . '<th>' . hsc($this->getLang('audit_event')) . '</th><th>' . hsc($this->getLang('audit_user')) . '</th>'
            . '<th>' . hsc($this->getLang('audit_app')) . '</th>'
            . ($compact ? '' : '<th>' . hsc($this->getLang('audit_ip')) . '</th>')
            . '<th>' . hsc($this->getLang('audit_detail')) . '</th></tr></thead><tbody>';
        foreach ($events as $e) {
            $ev = (string)($e['event'] ?? '');
            $client = (string)($e['client'] ?? '');
            $name = $apps[$client]['name'] ?? ($e['client_name'] ?? '');
            $t = (int)($e['time'] ?? 0);
            echo '<tr><td class="oidc-nowrap">' . ($compact ? $this->ago($t) : '<span title="' . hsc($this->agoText($t)) . '">'
                    . hsc(dformat($t)) . '</span>') . '</td>'
                . '<td><span class="oidc-badge oidc-badge-' . ($tone[$ev] ?? 'neutral') . '">'
                . hsc($this->getLang('ev_' . $ev) ?: $ev) . '</span></td>'
                . '<td>' . hsc((string)($e['user'] ?? '')) . '</td>'
                . '<td>' . ($client !== '' && isset($apps[$client])
                    ? '<a href="' . $this->url(['app' => $client]) . '">' . hsc($name) . '</a>' : hsc($name)) . '</td>'
                . ($compact ? '' : '<td class="oidc-nowrap oidc-muted">' . hsc((string)($e['ip'] ?? '')) . '</td>')
                . '<td class="oidc-muted">' . hsc((string)($e['detail'] ?? '')) . '</td></tr>';
        }
        echo '</tbody></table></div>';
    }

    protected function pager(int $page, int $pages, array $params): void
    {
        if ($pages <= 1) return;
        echo '<nav class="oidc-pager">';
        if ($page > 1) echo '<a class="oidc-btn" href="' . $this->url($params + ['p' => $page - 1]) . '">← ' . hsc($this->getLang('prev')) . '</a>';
        echo '<span class="oidc-muted">' . sprintf(hsc($this->getLang('page_of')), $page, $pages) . '</span>';
        if ($page < $pages) echo '<a class="oidc-btn" href="' . $this->url($params + ['p' => $page + 1]) . '">' . hsc($this->getLang('next')) . ' →</a>';
        echo '</nav>';
    }

    // ══ Setup ═════════════════════════════════════════════════════════════════

    protected function tabSetup(array $quick): void
    {
        $checks = $quick;
        if ($this->helper->getDataDir() !== null) $checks[] = $this->checkDataDirPrivacy($this->helper->getDataDir());
        $checks[] = $this->checkEndpoint();

        echo '<section class="oidc-card oidc-panel"><h2>' . hsc($this->getLang('status')) . '</h2>'
            . '<table class="oidc-table oidc-checks"><tbody>';
        foreach ($checks as [$label, $state, $text, $extra]) {
            echo '<tr><th>' . hsc($label) . '</th><td><span class="oidc-badge oidc-badge-' . $state . '">'
                . hsc($this->getLang('st_' . $state)) . '</span></td><td>' . $text . $extra . '</td></tr>';
        }
        echo '</tbody></table></section>';

        $issuer = $this->helper->getIssuer();
        echo '<section class="oidc-card oidc-panel"><h2>' . hsc($this->getLang('endpoints')) . '</h2><table class="oidc-table"><tbody>';
        foreach ([
            'Issuer'        => $issuer,
            'Discovery'     => "$issuer/.well-known/openid-configuration",
            'JWKS'          => "$issuer/jwks",
            'Authorization' => "$issuer/authorize",
            'Token'         => "$issuer/token",
            'UserInfo'      => "$issuer/userinfo",
            'Revocation'    => "$issuer/revoke",
            'Sign-out'      => "$issuer/logout",
        ] as $label => $url) {
            echo '<tr><th>' . hsc($label) . '</th><td><code>' . hsc($url) . '</code></td></tr>';
        }
        echo '</tbody></table></section>';

        echo '<section class="oidc-card oidc-panel"><h2>' . hsc($this->getLang('rewrite')) . '</h2>';
        echo '<p class="oidc-muted">' . hsc($this->getLang('rewrite_intro')) . '</p>';
        foreach ($this->helper->getRewriteSnippets() as $label => $snippet) {
            echo '<p><b>' . hsc($label) . '</b></p><pre>' . hsc($snippet) . '</pre>';
        }
        echo '</section>';

        echo '<p><a class="oidc-btn" href="' . wl('', ['do' => 'admin', 'page' => 'config'])
            . '#plugin____oidcprovider____plugin_settings_name">' . hsc($this->getLang('open_settings')) . '</a></p>';
    }

    /**
     * Checks that are quick enough to run on every view.
     *
     * @return array<int,array{0:string,1:string,2:string,3:string}> [label, ok|warn|fail, html text, html extra]
     */
    protected function quickChecks(): array
    {
        $h = $this->helper;
        $checks = [];

        $checks[] = [$this->getLang('chk_php'), version_compare(PHP_VERSION, '8.2', '>=') ? 'ok' : 'fail', hsc(PHP_VERSION), ''];

        $needed = ['openssl', 'json', 'mbstring'];
        if (trim((string)$this->getConf('redis_host')) !== '') $needed[] = 'redis';
        $missing = array_filter($needed, static fn($e) => !extension_loaded($e));
        $checks[] = [$this->getLang('chk_ext'), $missing ? 'fail' : 'ok',
            $missing ? 'Missing: ' . hsc(implode(', ', $missing)) : hsc(implode(', ', $needed)), ''];

        $dir = $h->getDataDir();
        if ($dir === null) {
            $checks[] = [$this->getLang('chk_datadir'), 'fail', hsc($this->getLang('datadir_none')), ''];
        } else {
            $checks[] = [$this->getLang('chk_datadir'), 'ok', '<code>' . hsc($dir) . '</code><br><small class="oidc-muted">'
                . hsc($this->getLang('datadir_backup')) . '</small>', ''];
            $checks[] = $this->checkPermissions($dir);
        }

        $key = $dir === null ? null : $h->getActiveKey();
        $created = '';
        if ($key) {
            $file = "$dir/keys/" . basename((string)($key['file'] ?? $key['kid'] . '.pem'));
            $created = is_file($file) ? dformat(filemtime($file)) : '?';
        }
        $checks[] = [$this->getLang('chk_key'), $key ? 'ok' : 'fail',
            $key ? sprintf(hsc($this->getLang('key_active')), '<code>' . hsc($key['kid']) . '</code>', hsc($created))
                : hsc($this->getLang('key_none')),
            $dir === null ? '' : $this->actionButton('generate_key', $this->getLang($key ? 'key_rotate' : 'key_generate'),
                $key ? $this->getLang('key_rotate_hint') : '')];

        $redis = $h->getRedisStatus();
        $checks[] = [$this->getLang('chk_storage'), $redis['ok'] ? 'ok' : 'fail', hsc($redis['message']), ''];

        $locked = $h->getLockedIssuer();
        if ($h->hasIssuerMismatch()) {
            $names = $dir === null ? [] : array_column($h->getClientStore()->all(), 'name');
            $checks[] = [$this->getLang('chk_issuer'), 'fail',
                sprintf(hsc($this->getLang('issuer_mismatch')),
                    '<code>' . hsc($h->getConfiguredIssuer()) . '</code>', '<code>' . hsc($locked) . '</code>')
                . ($names ? ' ' . sprintf(hsc($this->getLang('issuer_apps')), hsc(implode(', ', $names))) : ''),
                $this->actionButton('accept_issuer', $this->getLang('issuer_accept'), '')];
        } elseif ($locked !== null) {
            $checks[] = [$this->getLang('chk_issuer'), 'ok',
                sprintf(hsc($this->getLang('issuer_locked')), '<code>' . hsc($locked) . '</code>', hsc($this->lockDate())), ''];
        } else {
            $checks[] = [$this->getLang('chk_issuer'), 'ok',
                sprintf(hsc($this->getLang('issuer_unlocked')), '<code>' . hsc($h->getConfiguredIssuer()) . '</code>'), ''];
        }

        $checks[] = $this->checkClientIp();
        if ($this->getConf('email_verified')) $checks[] = $this->checkEmailVerified();
        return $checks;
    }

    /**
     * Email addresses are sent as verified: that's only safe if people can't change their own.
     * (Apps that link accounts by verified email would otherwise let someone take over another
     * person's account by setting their address.)
     */
    protected function checkEmailVerified(): array
    {
        /** @var \dokuwiki\Extension\AuthPlugin $auth */
        global $auth;
        $label = $this->getLang('chk_email');
        // actionOK() covers disableactions and whether the backend allows profile changes at all
        $canChange = $auth && $auth->canDo('modMail') && actionOK('profile');
        return $canChange
            ? [$label, 'warn', $this->getLang('email_changeable'), '']
            : [$label, 'ok', hsc($this->getLang('email_fixed')), ''];
    }

    /**
     * Does the wiki see visitors' real addresses? Behind Cloudflare it often sees Cloudflare's.
     */
    protected function checkClientIp(): array
    {
        global $INPUT;
        $label = $this->getLang('chk_ip');
        $ip = clientIP(true);
        $cf = $INPUT->server->str('HTTP_CF_CONNECTING_IP');
        if ($cf === '') return [$label, 'ok', sprintf(hsc($this->getLang('ip_ok')), '<code>' . hsc($ip) . '</code>'), ''];
        if ($cf === $ip) return [$label, 'ok', sprintf(hsc($this->getLang('ip_cdn_ok')), '<code>' . hsc($ip) . '</code>'), ''];
        return [$label, 'warn', sprintf($this->getLang('ip_cdn_wrong'), '<code>' . hsc($ip) . '</code>', '<code>' . hsc($cf) . '</code>'), ''];
    }

    /**
     * Keys, secrets and the record key must not be readable by other users on the server.
     */
    protected function checkPermissions(string $dir): array
    {
        $label = $this->getLang('chk_perms');
        if (DIRECTORY_SEPARATOR === '\\') return [$label, 'ok', hsc($this->getLang('perms_ok')), ''];
        $open = [];
        $paths = array_merge([$dir], glob("$dir/keys/*.pem") ?: [],
            array_filter(["$dir/clients.json", "$dir/subjects.json", "$dir/record.key", "$dir/audit.log", "$dir/keys"], 'file_exists'));
        foreach ($paths as $p) {
            $perms = @fileperms($p);
            if ($perms !== false && ($perms & 0077)) $open[] = basename($p) . ' (' . substr(sprintf('%o', $perms), -3) . ')';
        }
        return $open
            ? [$label, 'warn', sprintf(hsc($this->getLang('perms_open')), hsc(implode(', ', $open))), '']
            : [$label, 'ok', hsc($this->getLang('perms_ok')), ''];
    }

    /**
     * Is the data folder reachable from the web? Only testable when it is inside the web root.
     */
    protected function checkDataDirPrivacy(string $dir): array
    {
        $label = $this->getLang('chk_webroot');
        $inside = $this->helper->isDataDirInsideWebRoot();
        if ($inside === false) return [$label, 'ok', hsc($this->getLang('datadir_outside')), ''];
        if ($inside === null) return [$label, 'warn', hsc($this->getLang('datadir_unknown')), ''];

        $probe = "$dir/webcheck.txt";
        @file_put_contents($probe, 'oidcprovider-probe');
        $rel = substr(realpath($dir), strlen($this->helper->getDocumentRoot()));
        $origin = preg_replace('#^(https?://[^/]+).*$#', '$1', DOKU_URL);
        $http = new DokuHTTPClient();
        $http->timeout = 5;
        $body = $http->get($origin . str_replace(DIRECTORY_SEPARATOR, '/', $rel) . '/webcheck.txt');
        $marker = "$dir/" . helper_plugin_oidcprovider::EXPOSED_MARKER;
        if ($body !== false && trim($body) === 'oidcprovider-probe') {
            // fail closed: no tokens are signed until this check passes again (the key must be rotated)
            @file_put_contents($marker, 'The data folder was readable from the web on ' . date('c') . "\n");
            return [$label, 'fail', hsc($this->getLang('datadir_inside_open')), ''];
        }
        if (is_file($marker)) @unlink($marker);
        return [$label, 'warn', hsc($this->getLang('datadir_inside_blocked')), ''];
    }

    /**
     * Fetch our own discovery document through the public URL (proves the rewrite rule works).
     */
    protected function checkEndpoint(): array
    {
        $label = $this->getLang('chk_endpoint');
        $issuer = $this->helper->getIssuer();
        $url = "$issuer/.well-known/openid-configuration";

        $http = new DokuHTTPClient();
        $http->timeout = 8;
        $body = $http->get($url);
        if ($body === false) {
            // A CDN (e.g. Cloudflare bot protection) can refuse the server's request to itself
            // before it ever reaches the wiki; that says nothing about the rewrite rule.
            $server = strtolower((string)($http->resp_headers['server'] ?? ''));
            if (in_array((int)$http->status, [403, 429, 503], true) && $server !== '' && strpos($server, 'litespeed') === false
                && strpos($server, 'apache') === false && strpos($server, 'nginx') === false) {
                return [$label, 'warn', sprintf(hsc($this->getLang('endpoint_cdn')),
                    '<code>' . hsc($url) . '</code>', hsc('HTTP ' . $http->status . ' from ' . $server)), ''];
            }
            $why = $http->status ? 'HTTP ' . $http->status : ($http->error ?: 'no response');
            return [$label, 'fail', sprintf(hsc($this->getLang('endpoint_fail')), '<code>' . hsc($url) . '</code>', hsc($why)), ''];
        }
        $doc = json_decode($body, true);
        if (!is_array($doc) || ($doc['issuer'] ?? '') !== $issuer) {
            return [$label, 'fail', sprintf(hsc($this->getLang('endpoint_wrong')), '<code>' . hsc($url) . '</code>'), ''];
        }
        return [$label, 'ok', sprintf(hsc($this->getLang('endpoint_ok')), '<code>' . hsc($url) . '</code>'), ''];
    }

    protected function lockDate(): string
    {
        $dir = $this->helper->getDataDir();
        $data = json_decode((string)@file_get_contents("$dir/issuer.lock"), true);
        return isset($data['locked_at']) ? dformat($data['locked_at']) : '?';
    }

    // ══ bits ══════════════════════════════════════════════════════════════════

    /**
     * Hidden fields for a POST form: security token, action and extra values.
     */
    protected function hidden(string $action, array $fields): string
    {
        $out = '<input type="hidden" name="sectok" value="' . getSecurityToken() . '">'
            . '<input type="hidden" name="oidcprovider_action" value="' . hsc($action) . '">';
        foreach ($fields as $k => $v) {
            $out .= '<input type="hidden" name="' . hsc($k) . '" value="' . hsc((string)$v) . '">';
        }
        return $out;
    }

    protected function actionButton(string $action, string $label, string $hint): string
    {
        return '<form method="post" action="' . $this->url(['tab' => 'setup']) . '" class="oidc-inline-form">'
            . $this->hidden($action, [])
            . '<button type="submit" class="oidc-btn oidc-btn-small">' . hsc($label) . '</button>'
            . ($hint !== '' ? '<small class="oidc-muted">' . hsc($hint) . '</small>' : '')
            . '</form>';
    }

    protected function agoText(int $t): string
    {
        $d = time() - $t;
        if ($d < 60) return $this->getLang('ago_now');
        if ($d < 3600) return sprintf($this->getLang('ago_min'), intdiv($d, 60));
        if ($d < 86400) return sprintf($this->getLang('ago_hour'), intdiv($d, 3600));
        if ($d < 86400 * 30) return sprintf($this->getLang('ago_day'), intdiv($d, 86400));
        return date('j M Y', $t);
    }

    /**
     * "5 min ago" style time, with the exact time as a tooltip.
     */
    protected function ago(int $t): string
    {
        return '<span title="' . hsc(dformat($t)) . '">' . hsc($this->agoText($t)) . '</span>';
    }
}
