<?php
/**
 * OpenID Connect Provider — front controller for all provider endpoints.
 *
 * Reached through a rewrite rule:  <wiki>/<issuer_path>/<route>  →  endpoint.php?route=<route>
 * (see the admin page or README for the rule for your web server). Without a rewrite rule,
 * endpoint.php/<route> also works, which the admin page uses for its self-test.
 *
 * @license GPL 2 (https://www.gnu.org/licenses/gpl-2.0.html)
 */

// Which endpoint? Taken from ?route= (rewrite) or PATH_INFO (no rewrite).
$route = (string)($_GET['route'] ?? '');
if ($route === '' && !empty($_SERVER['PATH_INFO'])) $route = (string)$_SERVER['PATH_INFO'];
$route = trim($route, '/');

// Only the browser-facing endpoints need the wiki session (to see who is logged in).
const OIDCPROVIDER_SESSION_ROUTES = ['authorize', 'logout'];
if (!in_array($route, OIDCPROVIDER_SESSION_ROUTES, true) && !defined('NOSESSION')) {
    define('NOSESSION', 1);
}

// The browser-facing endpoints must not log anyone in themselves. DokuWiki would accept a login
// from request parameters (u, p) or an Authorization header on any request, so a plain link to
// /authorize could sign a visitor in as someone else and carry that into every app. People log
// in on the wiki's own login form instead.
if (in_array($route, OIDCPROVIDER_SESSION_ROUTES, true)) {
    foreach (['u', 'p', 'r', 'http_credentials'] as $k) unset($_GET[$k], $_POST[$k], $_REQUEST[$k]);
    foreach (['HTTP_AUTHORIZATION', 'REDIRECT_HTTP_AUTHORIZATION', 'PHP_AUTH_USER', 'PHP_AUTH_PW'] as $k) unset($_SERVER[$k]);
}

if (!defined('DOKU_INC')) define('DOKU_INC', dirname(__DIR__, 3) . '/');
require_once DOKU_INC . 'inc/init.php';

use dokuwiki\plugin\oidcprovider\src\Authorize;
use dokuwiki\plugin\oidcprovider\src\Logout;
use dokuwiki\plugin\oidcprovider\src\OAuthError;
use dokuwiki\plugin\oidcprovider\src\Page;
use dokuwiki\plugin\oidcprovider\src\TokenService;

/** @var helper_plugin_oidcprovider $OIDC */
$OIDC = plugin_load('helper', 'oidcprovider');

// Back-channel routes run without a session, so DokuWiki hasn't set up its user database:
// load the auth backend (no login processing — these requests carry no wiki cookies).
if (defined('NOSESSION') && empty($auth)) {
    $auth = plugin_load('auth', $conf['authtype']);
    if (!$auth || !$auth->success) $auth = null;
}

/**
 * Send a JSON response and stop.
 *
 * @param mixed $data
 * @param array<string,string> $headers
 */
function oidcprovider_json(int $status, $data, bool $publicCache = false, array $headers = []): void
{
    http_response_code($status);
    header('Content-Type: application/json; charset=utf-8');
    header('X-Content-Type-Options: nosniff');
    if ($publicCache) {
        // Discovery and keys are public and safe to fetch cross-origin (browser-based apps need them).
        header('Access-Control-Allow-Origin: *');
        header('Cache-Control: public, max-age=300');
    } else {
        header('Cache-Control: no-store');
        header('Pragma: no-cache');
    }
    foreach ($headers as $k => $v) header("$k: $v");
    echo json_encode($data, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_PRETTY_PRINT);
    exit;
}

/**
 * CORS for the back-channel endpoints. They use no cookies, so allowing any origin exposes
 * nothing; it lets browser-based (public) apps call them. Answers preflight requests.
 */
function oidcprovider_cors(array $methods): void
{
    header('Access-Control-Allow-Origin: *');
    header('Access-Control-Allow-Headers: Authorization, Content-Type');
    header('Access-Control-Allow-Methods: ' . implode(', ', array_merge($methods, ['OPTIONS'])));
    header('Access-Control-Max-Age: 600');
    if (($_SERVER['REQUEST_METHOD'] ?? '') === 'OPTIONS') {
        http_response_code(204);
        exit;
    }
    if (!in_array($_SERVER['REQUEST_METHOD'] ?? '', $methods, true)) {
        oidcprovider_json(405, ['error' => 'invalid_request', 'error_description' => 'Method not allowed'],
            false, ['Allow' => implode(', ', $methods)]);
    }
}

$browserRoute = in_array($route, OIDCPROVIDER_SESSION_ROUTES, true);

try {
    // per-IP rate limit on everything except the public discovery documents
    if (in_array($route, ['authorize', 'token', 'userinfo', 'revoke', 'logout'], true)
        && ($_SERVER['REQUEST_METHOD'] ?? '') !== 'OPTIONS' && $OIDC->isRateLimited($route)) {
        header('Retry-After: 60');
        if ($browserRoute) {
            Page::show(429, $OIDC->getLang('err_rate_title'), '<p>' . hsc($OIDC->getLang('err_rate_text')) . '</p>');
        }
        oidcprovider_json(429, ['error' => 'temporarily_unavailable', 'error_description' => 'Too many requests'],
            false, ['Retry-After' => '60']);
    }

    switch ($route) {
        case '.well-known/openid-configuration':
            $issuer = $OIDC->getIssuer();
            oidcprovider_json(200, [
                'issuer'                                         => $issuer,
                'authorization_endpoint'                         => "$issuer/authorize",
                'token_endpoint'                                 => "$issuer/token",
                'userinfo_endpoint'                              => "$issuer/userinfo",
                'jwks_uri'                                       => "$issuer/jwks",
                'revocation_endpoint'                            => "$issuer/revoke",
                'end_session_endpoint'                           => "$issuer/logout",
                'response_types_supported'                       => ['code'],
                'response_modes_supported'                       => ['query'],
                'grant_types_supported'                          => ['authorization_code', 'refresh_token'],
                'subject_types_supported'                        => ['public'],
                'id_token_signing_alg_values_supported'          => ['RS256'],
                'code_challenge_methods_supported'               => ['S256'],
                'scopes_supported'                               => ['openid', 'profile', 'email', 'groups', 'offline_access'],
                'claims_supported'                               => [
                    'sub', 'iss', 'aud', 'exp', 'iat', 'auth_time', 'nonce',
                    'name', 'preferred_username', 'picture', 'email', 'email_verified', 'groups',
                ],
                'token_endpoint_auth_methods_supported'          => ['client_secret_basic', 'client_secret_post', 'none'],
                'revocation_endpoint_auth_methods_supported'     => ['client_secret_basic', 'client_secret_post', 'none'],
                'authorization_response_iss_parameter_supported' => true,
                'request_parameter_supported'                    => false,
                'request_uri_parameter_supported'                => false,
                'claims_parameter_supported'                     => false,
            ], true);

        case 'jwks':
            oidcprovider_json(200, $OIDC->getJwks(), true);

        case 'authorize':
            (new Authorize($OIDC))->handle($INPUT);
            exit;

        case 'logout':
            (new Logout($OIDC))->handle($INPUT);
            exit;

        case 'token':
            oidcprovider_cors(['POST']);
            oidcprovider_json(200, (new TokenService($OIDC))->token($_POST, $_SERVER));

        case 'userinfo':
            oidcprovider_cors(['GET', 'POST']);
            oidcprovider_json(200, (new TokenService($OIDC))->userinfo($_POST, $_SERVER));

        case 'revoke':
            oidcprovider_cors(['POST']);
            (new TokenService($OIDC))->revoke($_POST, $_SERVER);
            http_response_code(200);
            header('Cache-Control: no-store');
            exit;

        default:
            oidcprovider_json(404, ['error' => 'not_found']);
    }
} catch (OAuthError $e) {
    oidcprovider_json($e->status, $e->body(), false, $e->headers);
} catch (Throwable $e) {
    // details go to the wiki's error log only, never to the visitor
    \dokuwiki\Logger::error('oidcprovider: ' . $e->getMessage(), null, $e->getFile(), $e->getLine());
    if ($browserRoute) {
        Page::show(500, $OIDC->getLang('err_server'), '<p>' . hsc($OIDC->getLang('err_server_text')) . '</p>',
            $OIDC->getLang('authz_back_to_wiki'));
    }
    oidcprovider_json(500, ['error' => 'server_error']);
}
