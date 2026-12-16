<?php

declare(strict_types=1);

namespace UnitedWorkers\YourlsAccess;

use Closure;
use RuntimeException;

final class SigningKeyDownload
{
    /** @return array{int, string|false, int} */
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
        /** @var int $status */
        $status = curl_getinfo($curl, CURLINFO_RESPONSE_CODE);
        return [$status, is_string($body) ? $body : false, curl_errno($curl)];
    }

    /** @param Closure(string): array{0: int, 1: string|false, 2?: int} $download */
    public static function fetch(Closure $download, string $issuer): array
    {
        $response = $download($issuer . '/cdn-cgi/access/certs');
        [$status, $body] = $response;
        if (!is_string($body) || $status !== 200) {
            // cURL error numbers distinguish DNS, TLS and timeout failures, which all report HTTP 0.
            $errno = $response[2] ?? 0;
            $error = $errno !== 0 ? ", cURL error {$errno}" : '';
            throw new RuntimeException("Unable to fetch signing keys (HTTP {$status}{$error}).");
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
