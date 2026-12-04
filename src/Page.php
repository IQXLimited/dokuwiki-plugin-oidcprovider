<?php

namespace dokuwiki\plugin\oidcprovider\src;

/**
 * Minimal stand-alone HTML pages shown by the browser-facing endpoints (errors, "no access").
 *
 * Deliberately not rendered through the wiki template: these pages must never be framed, cached
 * or depend on anything that could fail half-way through a sign-in.
 *
 * @license GPL 2 (https://www.gnu.org/licenses/gpl-2.0.html)
 */
class Page
{
    /**
     * Headers for every browser-facing provider response.
     */
    public static function securityHeaders(): void
    {
        header('X-Frame-Options: DENY');
        header("Content-Security-Policy: frame-ancestors 'none'");
        header('Cache-Control: no-store');
        header('Pragma: no-cache');
        header('Referrer-Policy: no-referrer');
        header('X-Content-Type-Options: nosniff');
    }

    /**
     * Send a page and stop.
     *
     * @param string $title   plain text
     * @param string $message HTML (already escaped)
     */
    public static function show(int $status, string $title, string $message, string $linkText = '', string $head = ''): void
    {
        global $conf;
        http_response_code($status);
        self::securityHeaders();
        header('Content-Type: text/html; charset=utf-8');
        $site = hsc($conf['title'] ?? 'Wiki');
        $home = hsc(DOKU_URL);
        $link = $linkText !== '' ? '<p><a href="' . $home . '">' . hsc($linkText) . '</a></p>' : '';
        $title = hsc($title);
        echo <<<HTML
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<title>$title — $site</title>
$head
<style>
  body { font-family: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; background: #f5f5f5; color: #222;
         margin: 0; padding: 16px; }
  main { max-width: 34em; margin: 10vh auto; background: #fff; border: 1px solid #ddd; border-radius: 6px;
         padding: 1.5em 2em; }
  h1 { font-size: 1.3em; margin: 0 0 0.8em; }
  .site { color: #666; font-size: 0.9em; margin: 0 0 1.2em; }
  a { color: #2b73b7; }
  ul.scopes { list-style: none; padding: 0; margin: 1em 0 1.2em; border: 1px solid #e3e3e3; border-radius: 6px; }
  ul.scopes li { padding: .7em .9em; border-bottom: 1px solid #e3e3e3; display: flex; flex-direction: column; gap: .15em; }
  ul.scopes li:last-child { border-bottom: 0; }
  ul.scopes small { color: #666; }
  label.remember { display: block; margin: 0 0 1em; font-size: .95em; }
  p.actions { display: flex; gap: .6em; margin: 0 0 1em; }
  p.actions button, form button { font: inherit; padding: .5em 1.3em; border-radius: 6px; border: 1px solid #ccc;
         background: #fff; color: #222; cursor: pointer; }
  p.actions button.primary { background: #2b73b7; border-color: #2b73b7; color: #fff; font-weight: 600; }
  p.who { color: #666; font-size: .88em; margin: 0; display: flex; align-items: center; gap: .5em; flex-wrap: wrap; }
  p.who img { border-radius: 50%; }
  .signing { text-align: center; padding: .5em 0; }
  .signing img { border-radius: 50%; display: block; margin: 0 auto .8em; }
  .signing p.who { justify-content: center; }
  .spinner { width: 28px; height: 28px; margin: 0 auto 1em; border: 3px solid #d8e4f0; border-top-color: #2b73b7;
             border-radius: 50%; animation: spin .8s linear infinite; }
  @keyframes spin { to { transform: rotate(360deg); } }
  @media (prefers-reduced-motion: reduce) { .spinner { animation-duration: 2.4s; } }
  @media (prefers-color-scheme: dark) {
    body { background: #1b1b1b; color: #ddd; } main { background: #262626; border-color: #3a3a3a; }
    .site { color: #999; } a { color: #7ab3ea; }
    ul.scopes, ul.scopes li { border-color: #3a3a3a; } ul.scopes small, p.who { color: #999; }
    p.actions button, form button { background: #333; color: #ddd; border-color: #555; }
  }
</style>
</head>
<body><main>
<p class="site">$site</p>
<h1>$title</h1>
$message
$link
</main></body>
</html>
HTML;
        exit;
    }
}
