<?php

declare(strict_types=1);

namespace UnitedWorkers\YourlsAccess;

use Closure;
use RuntimeException;

final class SigningKeyDownload
{
    /** @return array{int, string} */
    public static function httpGet(string $url): array
    {
        $curl = curl_init($url);
        if (!$curl instanceof \CurlHandle) {
            throw new RuntimeException('Unable to initialize signing key request.');
        }
        curl_setopt_array($curl, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_CONNECTTIMEOUT => 2,
            CURLOPT_TIMEOUT => 5,
            CURLOPT_MAXFILESIZE => 131_072,
        ]);
        $body = curl_exec($curl);
        if (!is_string($body)) {
            // DNS, TLS and timeout failures all report HTTP 0. The cURL error number tells them apart.
            throw new RuntimeException('Unable to fetch signing keys (cURL error ' . curl_errno($curl) . ').');
        }
        /** @var int $status */
        $status = curl_getinfo($curl, CURLINFO_RESPONSE_CODE);
        return [$status, $body];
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
