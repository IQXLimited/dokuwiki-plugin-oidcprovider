<?php

namespace dokuwiki\plugin\oidcprovider\src;

/**
 * Just enough JWT: RS256 signing (and verifying, for tests and self-checks).
 *
 * @license GPL 2 (https://www.gnu.org/licenses/gpl-2.0.html)
 */
class Jwt
{
    /**
     * Sign claims with an RSA private key.
     *
     * @param array $key ['kid' => string, 'pem' => private key PEM]
     */
    public static function sign(array $claims, array $key): string
    {
        $header = ['alg' => 'RS256', 'typ' => 'JWT', 'kid' => $key['kid']];
        $input = self::b64(json_encode($header, JSON_UNESCAPED_SLASHES)) . '.'
            . self::b64(json_encode($claims, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE));
        $pk = openssl_pkey_get_private($key['pem']);
        if ($pk === false || !openssl_sign($input, $sig, $pk, OPENSSL_ALGO_SHA256)) {
            throw new \RuntimeException('Could not sign token');
        }
        return $input . '.' . self::b64($sig);
    }

    /**
     * Verify an RS256 token against a JWKS and return its claims (null if invalid).
     * Checks the signature only — callers check iss/aud/exp.
     */
    public static function verify(string $jwt, array $jwks): ?array
    {
        $parts = explode('.', $jwt);
        if (count($parts) !== 3) return null;
        $header = json_decode(self::unb64($parts[0]), true);
        if (($header['alg'] ?? '') !== 'RS256') return null;
        foreach ($jwks['keys'] ?? [] as $jwk) {
            if (($jwk['kid'] ?? '') !== ($header['kid'] ?? null)) continue;
            $pem = self::pemFromJwk($jwk);
            $ok = openssl_verify($parts[0] . '.' . $parts[1], self::unb64($parts[2]), $pem, OPENSSL_ALGO_SHA256);
            if ($ok !== 1) return null;
            $claims = json_decode(self::unb64($parts[1]), true);
            return is_array($claims) ? $claims : null;
        }
        return null;
    }

    /**
     * OIDC at_hash / c_hash: left half of the SHA-256 of the token, base64url.
     */
    public static function halfHash(string $token): string
    {
        return self::b64(substr(hash('sha256', $token, true), 0, 16));
    }

    public static function b64(string $bin): string
    {
        return rtrim(strtr(base64_encode($bin), '+/', '-_'), '=');
    }

    public static function unb64(string $s): string
    {
        return (string)base64_decode(strtr($s, '-_', '+/') . str_repeat('=', (4 - strlen($s) % 4) % 4));
    }

    /**
     * RSA public key PEM from a JWK (n, e), via a minimal DER encoding.
     */
    public static function pemFromJwk(array $jwk): string
    {
        $int = static function (string $bytes): string {
            if (ord($bytes[0]) > 0x7f) $bytes = "\0" . $bytes;
            return "\x02" . self::derLen(strlen($bytes)) . $bytes;
        };
        $rsa = $int(self::unb64($jwk['n'])) . $int(self::unb64($jwk['e']));
        $rsa = "\x30" . self::derLen(strlen($rsa)) . $rsa;
        $bitString = "\x03" . self::derLen(strlen($rsa) + 1) . "\0" . $rsa;
        $algo = "\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01\x05\x00";
        $spki = "\x30" . self::derLen(strlen($algo . $bitString)) . $algo . $bitString;
        return "-----BEGIN PUBLIC KEY-----\n" . chunk_split(base64_encode($spki), 64, "\n") . "-----END PUBLIC KEY-----\n";
    }

    protected static function derLen(int $len): string
    {
        if ($len < 0x80) return chr($len);
        $bytes = ltrim(pack('N', $len), "\0");
        return chr(0x80 | strlen($bytes)) . $bytes;
    }
}
