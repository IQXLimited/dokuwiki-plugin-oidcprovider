<?php

namespace dokuwiki\plugin\oidcprovider\src;

/**
 * An OAuth error response ({"error": …, "error_description": …}) for the JSON endpoints.
 *
 * @license GPL 2 (https://www.gnu.org/licenses/gpl-2.0.html)
 */
class OAuthError extends \Exception
{
    /** @var string */
    public $error;

    /** @var int */
    public $status;

    /** @var array<string,string> extra response headers */
    public $headers;

    public function __construct(string $error, string $description = '', int $status = 400, array $headers = [])
    {
        parent::__construct($description);
        $this->error = $error;
        $this->status = $status;
        $this->headers = $headers;
    }

    public function body(): array
    {
        $out = ['error' => $this->error];
        if ($this->getMessage() !== '') $out['error_description'] = $this->getMessage();
        return $out;
    }
}
