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

if (!defined('DOKU_INC')) define('DOKU_INC', dirname(__DIR__, 3) . '/');
require_once DOKU_INC . 'inc/init.php';

/** @var helper_plugin_oidcprovider $OIDC */
$OIDC = plugin_load('helper', 'oidcprovider');

/**
 * Send a JSON response and stop.
 *
 * @param mixed $data
 */
function oidcprovider_json(int $status, $data, bool $publicCache = false): void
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
    }
    echo json_encode($data, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_PRETTY_PRINT);
    exit;
}

try {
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
                'response_types_supported'                       => ['code'],
                'response_modes_supported'                       => ['query'],
                'grant_types_supported'                          => ['authorization_code', 'refresh_token'],
                'subject_types_supported'                        => ['public'],
                'id_token_signing_alg_values_supported'          => ['RS256'],
                'code_challenge_methods_supported'               => ['S256'],
                'scopes_supported'                               => ['openid', 'profile', 'email', 'groups', 'offline_access'],
                'claims_supported'                               => [
                    'sub', 'iss', 'aud', 'exp', 'iat', 'auth_time', 'nonce',
                    'name', 'preferred_username', 'email', 'email_verified', 'groups',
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
            (new \dokuwiki\plugin\oidcprovider\src\Authorize($OIDC))->handle($INPUT);
            exit;

        default:
            oidcprovider_json(404, ['error' => 'not_found']);
    }
} catch (Throwable $e) {
    \dokuwiki\Logger::error('oidcprovider: ' . $e->getMessage(), null, $e->getFile(), $e->getLine());
    oidcprovider_json(500, ['error' => 'server_error']);
}
