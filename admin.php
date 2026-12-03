<?php

use dokuwiki\Extension\AdminPlugin;
use dokuwiki\HTTP\DokuHTTPClient;

/**
 * OpenID Connect Provider — admin page (Admin → Single Sign-On)
 *
 * Phase 1: status panel, signing key generation/rotation, issuer lock, rewrite-rule help.
 *
 * @license GPL 2 (https://www.gnu.org/licenses/gpl-2.0.html)
 */
class admin_plugin_oidcprovider extends AdminPlugin
{
    /** @var helper_plugin_oidcprovider */
    protected $helper;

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

    /** @inheritdoc */
    public function handle()
    {
        global $INPUT;
        if (!$INPUT->post->has('oidcprovider_action')) return;
        if (!checkSecurityToken()) return;

        try {
            switch ($INPUT->post->str('oidcprovider_action')) {
                case 'generate_key':
                    $kid = $this->helper->generateKey();
                    msg(sprintf($this->getLang('key_generated'), hsc($kid)), 1);
                    break;
                case 'accept_issuer':
                    if ($this->helper->acceptConfiguredIssuer()) {
                        msg(sprintf($this->getLang('issuer_accepted'), hsc($this->helper->getIssuer())), 2);
                    }
                    break;
            }
        } catch (Throwable $e) {
            msg(sprintf($this->getLang('err_action'), hsc($e->getMessage())), -1);
        }
    }

    /** @inheritdoc */
    public function html()
    {
        echo '<div class="plugin_oidcprovider">';
        echo '<h1>' . hsc($this->getLang('menu')) . '</h1>';
        echo '<p>' . hsc($this->getLang('intro')) . '</p>';

        echo '<h2>' . hsc($this->getLang('status')) . '</h2>';
        echo '<table class="inline">';
        foreach ($this->collectChecks() as [$label, $state, $text, $extra]) {
            $colour = ['ok' => '#1e7e34', 'warn' => '#9a6700', 'fail' => '#b31d28'][$state];
            echo '<tr><th>' . hsc($label) . '</th>';
            echo '<td><b style="color:' . $colour . '">' . hsc($this->getLang('st_' . $state)) . '</b></td>';
            echo '<td>' . $text . $extra . '</td></tr>';
        }
        echo '</table>';

        echo '<h2>' . hsc($this->getLang('endpoints')) . '</h2><table class="inline">';
        $issuer = $this->helper->getIssuer();
        $rows = [
            'Issuer'    => $issuer,
            'Discovery' => "$issuer/.well-known/openid-configuration",
            'JWKS'      => "$issuer/jwks",
        ];
        foreach ($rows as $label => $url) {
            echo '<tr><th>' . hsc($label) . '</th><td><code>' . hsc($url) . '</code></td></tr>';
        }
        echo '</table>';

        echo '<h2>' . hsc($this->getLang('rewrite')) . '</h2>';
        echo '<p>' . hsc($this->getLang('rewrite_intro')) . '</p>';
        foreach ($this->helper->getRewriteSnippets() as $label => $snippet) {
            echo '<p><b>' . hsc($label) . '</b></p><pre>' . hsc($snippet) . '</pre>';
        }
        echo '</div>';
    }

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
            $checks[] = [$this->getLang('chk_issuer'), 'fail',
                sprintf(hsc($this->getLang('issuer_mismatch')),
                    '<code>' . hsc($h->getConfiguredIssuer()) . '</code>', '<code>' . hsc($locked) . '</code>'),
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
     * A one-button POST form for an admin action.
     */
    protected function actionButton(string $action, string $label, string $hint): string
    {
        global $ID;
        return '<form method="post" action="' . wl($ID, ['do' => 'admin', 'page' => 'oidcprovider']) . '" style="margin-top:6px">'
            . '<input type="hidden" name="sectok" value="' . getSecurityToken() . '">'
            . '<input type="hidden" name="oidcprovider_action" value="' . hsc($action) . '">'
            . '<button type="submit">' . hsc($label) . '</button>'
            . ($hint !== '' ? ' <small>' . hsc($hint) . '</small>' : '')
            . '</form>';
    }
}
