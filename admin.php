<?php

use dokuwiki\Extension\AdminPlugin;
use dokuwiki\HTTP\DokuHTTPClient;
use dokuwiki\plugin\oidcprovider\src\AccessPolicy;

/**
 * OpenID Connect Provider — admin page (Admin → Single Sign-On)
 *
 * Overview: status panel, registered apps, endpoints, rewrite-rule help.
 * App view (?app=<client id> or ?app=new): add/edit an app, its settings for the app's developer,
 * new secret, enable/disable, delete.
 *
 * Every change is a POST with a security token, followed by a redirect (so reloading never repeats
 * it). A newly issued client secret is carried across that redirect in the session and shown once.
 *
 * @license GPL 2 (https://www.gnu.org/licenses/gpl-2.0.html)
 */
class admin_plugin_oidcprovider extends AdminPlugin
{
    /** @var helper_plugin_oidcprovider */
    protected $helper;

    /** @var array|null secret to show once: ['id' => client id, 'secret' => secret] */
    protected $reveal;

    /** @var array|null submitted form values to redisplay after a validation error */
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

    // ── actions ───────────────────────────────────────────────────────────────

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
                    msg(sprintf($this->getLang('key_generated'), hsc($kid)), 1);
                    $this->redirect();
                    break;

                case 'accept_issuer':
                    if ($this->helper->acceptConfiguredIssuer()) {
                        msg(sprintf($this->getLang('issuer_accepted'), hsc($this->helper->getIssuer())), 2);
                    }
                    $this->redirect();
                    break;

                case 'save_app':
                    $this->saveApp($id);
                    break;

                case 'toggle_app':
                    $enable = $INPUT->post->bool('enable');
                    $this->helper->getClientStore()->setEnabled($id, $enable);
                    msg($this->getLang($enable ? 'app_enabled' : 'app_disabled'), 1);
                    $this->redirect($id);
                    break;

                case 'new_secret':
                    if (!$INPUT->post->bool('confirm')) {
                        msg($this->getLang('confirm_needed'), -1);
                        break;
                    }
                    $secret = $this->helper->getClientStore()->regenerateSecret($id);
                    $this->stashSecret($id, $secret);
                    msg($this->getLang('secret_regenerated'), 1);
                    $this->redirect($id);
                    break;

                case 'delete_app':
                    if (!$INPUT->post->bool('confirm')) {
                        msg($this->getLang('confirm_needed'), -1);
                        break;
                    }
                    $app = $this->helper->getClientStore()->get($id);
                    $this->helper->getClientStore()->delete($id);
                    msg(sprintf($this->getLang('app_deleted'), hsc($app['name'] ?? $id)), 1);
                    $this->redirect();
                    break;
            }
        } catch (Throwable $e) {
            msg(sprintf($this->getLang('err_action'), hsc($e->getMessage())), -1);
        }
    }

    /**
     * Validate and store the add/edit form. On errors, keeps the input for redisplay.
     */
    protected function saveApp(string $id): void
    {
        global $INPUT;
        /** @var \dokuwiki\Extension\AuthPlugin $auth */
        global $auth;

        $store = $this->helper->getClientStore();
        $existing = $id === '' ? null : $store->get($id);
        if ($id !== '' && $existing === null) throw new RuntimeException('Unknown app');

        $type = $INPUT->post->str('type') === AccessPolicy::TYPE_PUBLIC
            ? AccessPolicy::TYPE_PUBLIC : AccessPolicy::TYPE_CONFIDENTIAL;
        $claim = $INPUT->post->str('groups_claim');
        if (!in_array($claim, [AccessPolicy::CLAIM_PREFIX, AccessPolicy::CLAIM_ALL, AccessPolicy::CLAIM_NONE], true)) {
            $claim = AccessPolicy::CLAIM_PREFIX;
        }
        $data = [
            'name'           => trim($INPUT->post->str('name')),
            'type'           => $type,
            'redirect_uris'  => array_values(array_unique(array_filter(array_map('trim',
                preg_split('/\R/', $INPUT->post->str('redirect_uris')) ?: []), 'strlen'))),
            'allowed_groups' => array_values(array_unique(array_filter(array_map([$auth, 'cleanGroup'],
                AccessPolicy::splitList($INPUT->post->str('allowed_groups'))), 'strlen'))),
            'extra_users'    => array_values(array_unique(array_filter(array_map([$auth, 'cleanUser'],
                AccessPolicy::splitList($INPUT->post->str('extra_users'))), 'strlen'))),
            'groups_claim'   => $claim,
        ];

        // validation
        $errors = [];
        if ($data['name'] === '' || mb_strlen($data['name']) > 80) $errors[] = $this->getLang('err_name');
        foreach ($store->all() as $otherId => $other) {
            if ($otherId !== $id && strcasecmp($other['name'] ?? '', $data['name']) === 0) {
                $errors[] = sprintf($this->getLang('err_name_taken'), hsc($data['name']));
            }
        }
        if (!$data['redirect_uris']) $errors[] = $this->getLang('err_redirect_none');
        foreach ($data['redirect_uris'] as $uri) {
            $err = AccessPolicy::validateRedirectUri($uri, $type);
            if ($err !== null) $errors[] = sprintf($this->getLang($err), '<code>' . hsc($uri) . '</code>');
        }
        if ($errors) {
            foreach ($errors as $e) msg($e, -1);
            $this->form = $data + ['id' => $id];
            return;
        }

        // store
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
        $this->redirect($id);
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
        $out = [];
        if (!$app['allowed_groups'] && !$app['extra_users']) {
            return [$this->getLang('warn_nobody')];
        }
        $groups = $this->helper->getWikiGroups();
        if ($groups !== null) {
            foreach (array_diff($app['allowed_groups'], $groups) as $g) {
                $out[] = sprintf($this->getLang('warn_empty_group'), hsc($g));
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
     * Redirect back to the overview or an app's page (POST → redirect → GET).
     */
    protected function redirect(string $app = ''): void
    {
        global $ID;
        $params = ['do' => 'admin', 'page' => 'oidcprovider'];
        if ($app !== '') $params['app'] = $app;
        send_redirect(wl($ID, $params, true, '&'));
    }

    // ── output ────────────────────────────────────────────────────────────────

    /** @inheritdoc */
    public function html()
    {
        global $INPUT;
        echo '<div class="plugin_oidcprovider">';

        $app = $this->form['id'] ?? $INPUT->str('app');
        if ($this->helper->getDataDir() !== null && ($this->form !== null || $app !== '')) {
            $this->htmlApp($this->form !== null && $app === '' ? 'new' : $app);
        } else {
            $this->htmlOverview();
        }
        echo '</div>';
    }

    protected function htmlOverview(): void
    {
        echo '<h1>' . hsc($this->getLang('menu')) . '</h1>';
        echo '<p>' . hsc($this->getLang('intro')) . '</p>';

        echo '<h2>' . hsc($this->getLang('status')) . '</h2>';
        echo '<table class="inline">';
        $endpointOk = true;
        foreach ($this->collectChecks() as [$label, $state, $text, $extra]) {
            if ($label === $this->getLang('chk_endpoint') && $state !== 'ok') $endpointOk = false;
            echo '<tr><th>' . hsc($label) . '</th>';
            echo '<td><span class="oidc-state oidc-' . $state . '">' . hsc($this->getLang('st_' . $state)) . '</span></td>';
            echo '<td>' . $text . $extra . '</td></tr>';
        }
        echo '</table>';

        $this->htmlAppList();
        $this->htmlAudit();

        echo '<h2>' . hsc($this->getLang('endpoints')) . '</h2><table class="inline">';
        $issuer = $this->helper->getIssuer();
        foreach ([
            'Issuer'    => $issuer,
            'Discovery' => "$issuer/.well-known/openid-configuration",
            'JWKS'      => "$issuer/jwks",
        ] as $label => $url) {
            echo '<tr><th>' . hsc($label) . '</th><td><code>' . hsc($url) . '</code></td></tr>';
        }
        echo '</table>';

        // the rewrite help is only interesting until the endpoint works
        echo '<details' . ($endpointOk ? '' : ' open') . '><summary><b>' . hsc($this->getLang('rewrite')) . '</b></summary>';
        echo '<p>' . hsc($this->getLang('rewrite_intro')) . '</p>';
        foreach ($this->helper->getRewriteSnippets() as $label => $snippet) {
            echo '<p><b>' . hsc($label) . '</b></p><pre>' . hsc($snippet) . '</pre>';
        }
        echo '</details>';
    }

    protected function htmlAppList(): void
    {
        echo '<h2>' . hsc($this->getLang('apps')) . '</h2>';
        $apps = $this->helper->getDataDir() === null ? [] : $this->helper->getClientStore()->all();

        if (!$apps) {
            echo '<p>' . hsc($this->getLang('apps_none')) . '</p>';
        } else {
            echo '<table class="inline oidc-apps"><tr>'
                . '<th>' . hsc($this->getLang('f_name')) . '</th>'
                . '<th>' . hsc($this->getLang('f_type')) . '</th>'
                . '<th>' . hsc($this->getLang('who')) . '</th>'
                . '<th>' . hsc($this->getLang('f_redirects')) . '</th>'
                . '<th>' . hsc($this->getLang('state')) . '</th></tr>';
            foreach ($apps as $id => $app) {
                echo '<tr><td><a href="' . $this->appUrl($id) . '"><b>' . hsc($app['name']) . '</b></a></td>';
                echo '<td>' . hsc($this->getLang('type_' . $app['type'] . '_short')) . '</td>';
                echo '<td>' . $this->whoText($app) . '</td>';
                echo '<td>' . implode('<br>', array_map(static fn($u) => '<code>' . hsc($u) . '</code>',
                        $app['redirect_uris'])) . '</td>';
                echo '<td>' . (!empty($app['enabled'])
                        ? '<span class="oidc-state oidc-ok">' . hsc($this->getLang('enabled')) . '</span>'
                        : '<span class="oidc-state oidc-fail">' . hsc($this->getLang('disabled')) . '</span>') . '</td></tr>';
            }
            echo '</table>';
        }
        if ($this->helper->getDataDir() !== null) {
            echo '<p><a class="button" href="' . $this->appUrl('new') . '">' . hsc($this->getLang('app_add')) . '</a></p>';
        }
    }

    /**
     * The most recent sign-ins and refusals.
     */
    protected function htmlAudit(): void
    {
        if ($this->helper->getDataDir() === null) return;
        echo '<h2>' . hsc($this->getLang('audit')) . '</h2>';
        $events = $this->helper->getAuditLog()->recent(30);
        if (!$events) {
            echo '<p>' . hsc($this->getLang('audit_none')) . '</p>';
            return;
        }
        $state = ['signin' => 'ok', 'denied' => 'warn', 'error' => 'fail'];
        echo '<table class="inline oidc-audit"><tr>';
        foreach (['audit_time', 'audit_event', 'audit_user', 'audit_app', 'audit_ip', 'audit_detail'] as $k) {
            echo '<th>' . hsc($this->getLang($k)) . '</th>';
        }
        echo '</tr>';
        foreach ($events as $e) {
            $ev = (string)($e['event'] ?? '');
            $label = $this->getLang('ev_' . $ev) ?: $ev;
            echo '<tr><td>' . hsc(dformat((int)($e['time'] ?? 0))) . '</td>'
                . '<td><span class="oidc-state oidc-' . ($state[$ev] ?? 'warn') . '">' . hsc($label) . '</span></td>'
                . '<td>' . hsc((string)($e['user'] ?? '')) . '</td>'
                . '<td>' . hsc((string)($e['client_name'] ?? ($e['client'] ?? ''))) . '</td>'
                . '<td>' . hsc((string)($e['ip'] ?? '')) . '</td>'
                . '<td>' . hsc((string)($e['detail'] ?? '')) . '</td></tr>';
        }
        echo '</table>';
    }

    /**
     * "Who can sign in" summary for an app.
     */
    protected function whoText(array $app): string
    {
        $parts = [];
        if ($app['allowed_groups']) {
            $parts[] = hsc($this->getLang('who_groups')) . ' ' . implode(', ', array_map(
                    static fn($g) => '<code>' . hsc($g) . '</code>', $app['allowed_groups']));
        }
        if ($app['extra_users']) {
            $parts[] = hsc($this->getLang('who_users')) . ' ' . implode(', ', array_map(
                    static fn($u) => '<code>' . hsc($u) . '</code>', $app['extra_users']));
        }
        return $parts ? implode('<br>', $parts) : '<em>' . hsc($this->getLang('who_nobody')) . '</em>';
    }

    /**
     * Add/edit view for one app.
     */
    protected function htmlApp(string $id): void
    {
        $store = $this->helper->getClientStore();
        $isNew = $id === 'new' || $id === '';
        $saved = $isNew ? null : $store->get($id);
        if (!$isNew && $saved === null) {
            echo '<p><a href="' . $this->appUrl('') . '">&larr; ' . hsc($this->getLang('back')) . '</a></p>';
            echo '<p>' . hsc($this->getLang('app_unknown')) . '</p>';
            return;
        }
        $app = $this->form ?? $saved ?? [
            'name' => '', 'type' => AccessPolicy::TYPE_CONFIDENTIAL, 'redirect_uris' => [],
            'allowed_groups' => [], 'extra_users' => [], 'groups_claim' => AccessPolicy::CLAIM_PREFIX,
        ];

        echo '<p><a href="' . $this->appUrl('') . '">&larr; ' . hsc($this->getLang('back')) . '</a></p>';
        echo '<h1>' . hsc($isNew ? $this->getLang('app_add') : $saved['name']) . '</h1>';

        if ($saved && $this->reveal && $this->reveal['id'] === $id) {
            echo '<div class="oidc-reveal"><p><b>' . hsc($this->getLang('secret_once')) . '</b></p>';
            echo '<p><label>' . hsc($this->getLang('client_secret')) . '<br><input type="text" readonly size="60" '
                . 'onfocus="this.select()" value="' . hsc($this->reveal['secret']) . '"></label></p></div>';
        }

        if ($saved) {
            if (empty($saved['enabled'])) echo '<div class="error">' . hsc($this->getLang('app_is_disabled')) . '</div>';
            $this->htmlAppSettingsBox($id, $saved);
        }

        $this->htmlAppForm($isNew ? '' : $id, $app);

        if ($saved) $this->htmlAppDanger($id, $saved);
    }

    /**
     * Copy-paste block of everything the app's developer needs.
     */
    protected function htmlAppSettingsBox(string $id, array $app): void
    {
        $issuer = $this->helper->getIssuer();
        $confidential = $app['type'] === AccessPolicy::TYPE_CONFIDENTIAL;
        $lines = [
            'Issuer'              => $issuer,
            'Discovery URL'       => "$issuer/.well-known/openid-configuration",
            'Client ID'           => $id,
            'Client secret'       => $confidential ? $this->getLang('secret_hidden') : $this->getLang('secret_none'),
            'Token endpoint auth' => $confidential ? 'client_secret_basic (or client_secret_post)' : 'none',
            'Redirect URI(s)'     => implode("\n                     ", $app['redirect_uris']),
            'Scopes'              => 'openid profile email groups (+ offline_access for a refresh token)',
            'PKCE'                => 'required, S256',
            'ID token signing'    => 'RS256 (keys from the discovery jwks_uri)',
        ];
        echo '<h2>' . hsc($this->getLang('settings_box')) . '</h2>';
        echo '<p>' . hsc($this->getLang('settings_box_intro')) . '</p><pre class="oidc-settings">';
        foreach ($lines as $k => $v) echo hsc(str_pad($k . ':', 21) . $v) . "\n";
        echo '</pre>';
    }

    protected function htmlAppForm(string $id, array $app): void
    {
        $groups = $this->helper->getWikiGroups();
        $prefix = $this->helper->getGroupsClaimPrefix();

        echo '<h2>' . hsc($this->getLang($id === '' ? 'app_details' : 'app_edit')) . '</h2>';
        echo '<form method="post" action="' . $this->appUrl($id === '' ? 'new' : $id) . '" class="oidc-form">';
        echo $this->hidden('save_app', $id);

        echo '<p><label><b>' . hsc($this->getLang('f_name')) . '</b><br>'
            . '<input type="text" name="name" required maxlength="80" size="40" value="' . hsc($app['name']) . '"></label></p>';

        echo '<fieldset><legend>' . hsc($this->getLang('f_type')) . '</legend>';
        foreach ([AccessPolicy::TYPE_CONFIDENTIAL, AccessPolicy::TYPE_PUBLIC] as $t) {
            echo '<label class="oidc-radio"><input type="radio" name="type" value="' . $t . '"'
                . ($app['type'] === $t ? ' checked' : '') . '> <b>' . hsc($this->getLang('type_' . $t)) . '</b> &mdash; '
                . hsc($this->getLang('type_' . $t . '_hint')) . '</label>';
        }
        echo '</fieldset>';

        echo '<p><label><b>' . hsc($this->getLang('f_redirects')) . '</b><br>'
            . '<textarea name="redirect_uris" rows="3" cols="70" required placeholder="https://app.example.com/auth/callback">'
            . hsc(implode("\n", $app['redirect_uris'])) . '</textarea></label><br>'
            . '<small>' . hsc($this->getLang('f_redirects_hint')) . '</small></p>';

        echo '<p><label><b>' . hsc($this->getLang('f_groups')) . '</b><br>'
            . '<input type="text" name="allowed_groups" size="50" placeholder="app_example" value="'
            . hsc(implode(', ', $app['allowed_groups'])) . '"></label><br>'
            . '<small>' . hsc($this->getLang('f_groups_hint')) . '</small>';
        if ($groups !== null) {
            echo '<br><small>' . hsc($this->getLang('f_groups_existing')) . ' '
                . ($groups ? implode(', ', array_map(static fn($g) => '<code>' . hsc($g) . '</code>', $groups)) : '&mdash;')
                . '</small>';
        }
        echo '</p>';

        echo '<p><label><b>' . hsc($this->getLang('f_users')) . '</b><br>'
            . '<input type="text" name="extra_users" size="50" value="' . hsc(implode(', ', $app['extra_users'])) . '"></label><br>'
            . '<small>' . hsc($this->getLang('f_users_hint')) . '</small></p>';

        echo '<p><label><b>' . hsc($this->getLang('f_claim')) . '</b><br><select name="groups_claim">';
        foreach ([
            AccessPolicy::CLAIM_PREFIX => sprintf($this->getLang('claim_prefix'), $prefix),
            AccessPolicy::CLAIM_ALL    => $this->getLang('claim_all'),
            AccessPolicy::CLAIM_NONE   => $this->getLang('claim_none'),
        ] as $v => $label) {
            echo '<option value="' . $v . '"' . ($app['groups_claim'] === $v ? ' selected' : '') . '>' . hsc($label) . '</option>';
        }
        echo '</select></label></p>';

        echo '<p><button type="submit">' . hsc($this->getLang($id === '' ? 'app_create' : 'app_save')) . '</button></p>';
        echo '</form>';
    }

    /**
     * New secret, enable/disable, delete.
     */
    protected function htmlAppDanger(string $id, array $app): void
    {
        echo '<h2>' . hsc($this->getLang('app_manage')) . '</h2>';
        echo '<div class="oidc-manage">';

        // enable / disable
        $enabled = !empty($app['enabled']);
        echo '<form method="post" action="' . $this->appUrl($id) . '">' . $this->hidden('toggle_app', $id)
            . '<input type="hidden" name="enable" value="' . ($enabled ? '0' : '1') . '">'
            . '<button type="submit">' . hsc($this->getLang($enabled ? 'app_disable' : 'app_enable')) . '</button> '
            . '<small>' . hsc($this->getLang($enabled ? 'app_disable_hint' : 'app_enable_hint')) . '</small></form>';

        // new secret
        if ($app['type'] === AccessPolicy::TYPE_CONFIDENTIAL) {
            $created = isset($app['secret_created']) ? dformat($app['secret_created']) : '?';
            echo '<form method="post" action="' . $this->appUrl($id) . '">' . $this->hidden('new_secret', $id)
                . '<p><small>' . sprintf(hsc($this->getLang('secret_created')), hsc($created)) . '</small></p>'
                . '<label><input type="checkbox" name="confirm" value="1"> ' . hsc($this->getLang('secret_confirm')) . '</label>'
                . '<button type="submit">' . hsc($this->getLang('secret_new')) . '</button></form>';
        }

        // delete
        echo '<form method="post" action="' . $this->appUrl($id) . '">' . $this->hidden('delete_app', $id)
            . '<label><input type="checkbox" name="confirm" value="1"> ' . hsc($this->getLang('delete_confirm')) . '</label>'
            . '<button type="submit">' . hsc($this->getLang('app_delete')) . '</button></form>';

        echo '</div>';
    }

    protected function hidden(string $action, string $id): string
    {
        return '<input type="hidden" name="sectok" value="' . getSecurityToken() . '">'
            . '<input type="hidden" name="oidcprovider_action" value="' . hsc($action) . '">'
            . '<input type="hidden" name="app" value="' . hsc($id) . '">';
    }

    protected function appUrl(string $app): string
    {
        global $ID;
        $params = ['do' => 'admin', 'page' => 'oidcprovider'];
        if ($app !== '') $params['app'] = $app;
        return wl($ID, $params);
    }

    // ── status checks ─────────────────────────────────────────────────────────

    /**
     * Run every status check.
     *
     * @return array<int,array{0:string,1:string,2:string,3:string}> [label, ok|warn|fail, html text, html extra]
     */
    protected function collectChecks(): array
    {
        $h = $this->helper;
        $checks = [];

        // PHP and extensions
        $checks[] = [$this->getLang('chk_php'), version_compare(PHP_VERSION, '8.2', '>=') ? 'ok' : 'fail',
            hsc(PHP_VERSION), ''];

        $needed = ['openssl', 'json', 'mbstring'];
        if (trim((string)$this->getConf('redis_host')) !== '') $needed[] = 'redis';
        $missing = array_filter($needed, fn($e) => !extension_loaded($e));
        $checks[] = [$this->getLang('chk_ext'), $missing ? 'fail' : 'ok',
            $missing ? 'Missing: ' . hsc(implode(', ', $missing)) : hsc(implode(', ', $needed)), ''];

        // data folder
        $dir = $h->getDataDir();
        if ($dir === null) {
            $checks[] = [$this->getLang('chk_datadir'), 'fail', hsc($this->getLang('datadir_none')), ''];
        } else {
            $checks[] = [$this->getLang('chk_datadir'), 'ok', '<code>' . hsc($dir) . '</code>', ''];
            $checks[] = $this->checkDataDirPrivacy($dir);
        }

        // signing key
        $key = $dir === null ? null : $h->getActiveKey();
        $created = '';
        if ($key) {
            $file = "$dir/keys/{$key['kid']}.pem";
            $created = is_file($file) ? dformat(filemtime($file)) : '?';
        }
        $checks[] = [$this->getLang('chk_key'), $key ? 'ok' : 'warn',
            $key ? sprintf(hsc($this->getLang('key_active')), '<code>' . hsc($key['kid']) . '</code>', hsc($created))
                 : hsc($this->getLang('key_none')),
            $dir === null ? '' : $this->actionButton('generate_key', $this->getLang($key ? 'key_rotate' : 'key_generate'),
                $key ? $this->getLang('key_rotate_hint') : '')];

        // short-lived data store
        $redis = $h->getRedisStatus();
        $checks[] = [$this->getLang('chk_storage'), $redis['ok'] ? 'ok' : 'fail', hsc($redis['message']), ''];

        // issuer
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

        // endpoint self-test
        $checks[] = $this->checkEndpoint();

        return $checks;
    }

    /**
     * Is the data folder reachable from the web? Only testable when it is inside the web root.
     */
    protected function checkDataDirPrivacy(string $dir): array
    {
        $label  = $this->getLang('chk_webroot');
        $inside = $this->helper->isDataDirInsideWebRoot();
        if ($inside === false) return [$label, 'ok', hsc($this->getLang('datadir_outside')), ''];
        if ($inside === null) return [$label, 'warn', hsc($this->getLang('datadir_unknown')), ''];

        // inside the web root: try to fetch a harmless probe file over HTTP
        $probe = "$dir/webcheck.txt";
        @file_put_contents($probe, 'oidcprovider-probe');
        $rel = substr(realpath($dir), strlen($this->helper->getDocumentRoot()));
        $origin = preg_replace('#^(https?://[^/]+).*$#', '$1', DOKU_URL);
        $http = new DokuHTTPClient();
        $http->timeout = 5;
        $body = $http->get($origin . str_replace(DIRECTORY_SEPARATOR, '/', $rel) . '/webcheck.txt');
        if ($body !== false && trim($body) === 'oidcprovider-probe') {
            return [$label, 'fail', hsc($this->getLang('datadir_inside_open')), ''];
        }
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

    /**
     * A one-button POST form for an overview action.
     */
    protected function actionButton(string $action, string $label, string $hint): string
    {
        return '<form method="post" action="' . $this->appUrl('') . '" style="margin-top:6px">'
            . $this->hidden($action, '')
            . '<button type="submit">' . hsc($label) . '</button>'
            . ($hint !== '' ? ' <small>' . hsc($hint) . '</small>' : '')
            . '</form>';
    }
}
