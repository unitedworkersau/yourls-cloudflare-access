<?php

declare(strict_types=1);

namespace UnitedWorkers\YourlsAccess;

use Closure;
use RuntimeException;
use WpOrg\Requests\Response;

final class SigningKeyDownload
{
    /** @return array{int, string} */
    public static function httpGet(string $url): array
    {
        // YOURLS returns the logged message on a transport error, and another plugin's
        // shunt_yourls_http_request filter can return anything.
        // @mago-expect analysis:mixed-assignment
        $response = yourls_http_get($url, options: [
            // Requests would follow a redirect from https to http.
            'follow_redirects' => false,
            'timeout' => 5,
            'connect_timeout' => 2,
            // Requests truncates rather than aborts, so an oversized set fails as invalid JSON.
            'max_bytes' => 131_072,
        ]);
        if (!$response instanceof Response) {
            throw new RuntimeException('Unable to fetch signing keys (no HTTP response).');
        }
        return [(int) $response->status_code, $response->body];
    }

    /** @param Closure(string): array{int, string|false} $download */
    public static function fetch(Closure $download, string $issuer): array
    {
        [$status, $body] = $download($issuer . '/cdn-cgi/access/certs');
        if (!is_string($body) || $status !== 200) {
            throw new RuntimeException("Unable to fetch signing keys (HTTP {$status}).");
        }
        return self::keyList(
            json_decode($body, associative: true, depth: 12, flags: JSON_THROW_ON_ERROR)['keys'] ?? null,
        );
    }

    private static function keyList(mixed $keys): array
    {
        if (!is_array($keys) || !$keys || !array_is_list($keys)) {
            throw new RuntimeException('Invalid signing keys.');
        }
        return $keys;
    }
}
