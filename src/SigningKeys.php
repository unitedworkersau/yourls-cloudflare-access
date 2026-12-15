<?php

declare(strict_types=1);

namespace UnitedWorkers\YourlsAccess;

use Firebase\JWT\JWK;
use Firebase\JWT\Key;
use RuntimeException;
use UnexpectedValueException;

final class SigningKeys
{
    private const OPTION = 'uwu_cloudflare_access_jwks';
    private const TTL = 3600;
    private const REFRESH_INTERVAL = 60;

    public static function resolve(string $issuer, string $kid): Key
    {
        $cache = yourls_get_option(self::OPTION);
        $now = time();
        if (is_array($cache) && ($cache['issuer'] ?? null) === $issuer
            && is_int($cache['fetched'] ?? null) && is_array($cache['keys'] ?? null)) {
            $age = $now - $cache['fetched'];
            if ($age >= 0 && $age < self::TTL) {
                $key = self::find($cache['keys'], $kid);
                if ($key !== null) {
                    return $key;
                }
                // Limit extra requests for unknown key IDs during rotation.
                if ($age < self::REFRESH_INTERVAL) {
                    throw new UnexpectedValueException('Unknown signing key.');
                }
            }
        }

        $keys = self::download($issuer);
        $key = self::find($keys, $kid);
        yourls_update_option(self::OPTION, ['issuer' => $issuer, 'fetched' => $now, 'keys' => $keys]);
        return $key ?? throw new UnexpectedValueException('Unknown signing key.');
    }

    private static function find(array $keys, string $kid): ?Key
    {
        foreach ($keys as $key) {
            if (($key['kid'] ?? null) === $kid && ($key['kty'] ?? null) === 'RSA'
                && ($key['alg'] ?? 'RS256') === 'RS256' && ($key['use'] ?? 'sig') === 'sig') {
                return JWK::parseKey($key, 'RS256');
            }
        }
        return null;
    }

    private static function download(string $issuer): array
    {
        $curl = curl_init($issuer . '/cdn-cgi/access/certs');
        curl_setopt_array($curl, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_CONNECTTIMEOUT => 2,
            CURLOPT_TIMEOUT => 5,
            CURLOPT_MAXFILESIZE => 131072,
        ]);
        $body = curl_exec($curl);
        if (!is_string($body) || curl_getinfo($curl, CURLINFO_RESPONSE_CODE) !== 200) {
            throw new RuntimeException('Unable to fetch signing keys.');
        }
        $keys = json_decode($body, true, 12, JSON_THROW_ON_ERROR)['keys'] ?? null;
        if (!is_array($keys) || !$keys || !array_is_list($keys)) {
            throw new RuntimeException('Invalid signing keys.');
        }
        return $keys;
    }
}
