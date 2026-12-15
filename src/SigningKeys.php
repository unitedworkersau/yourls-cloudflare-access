<?php

declare(strict_types=1);

namespace UnitedWorkers\YourlsAccess;

use Firebase\JWT\JWK;
use Firebase\JWT\JWT;
use Firebase\JWT\Key;
use RuntimeException;
use Throwable;
use UnexpectedValueException;

final class SigningKeys
{
    private const OPTION = 'uwu_cloudflare_access_jwks';
    private const FAILURE_OPTION = 'uwu_cloudflare_access_jwks_failure';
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

        // A failed refresh must never replace the last good set or extend its lifetime.
        $failure = yourls_get_option(self::FAILURE_OPTION);
        if (($failure['issuer'] ?? null) === $issuer && is_int($failure['at'] ?? null)
            && $failure['at'] <= $now && $now - $failure['at'] < self::REFRESH_INTERVAL) {
            throw new RuntimeException('Signing key refresh temporarily unavailable.');
        }

        try {
            $keys = self::download($issuer);
            $parsed = self::validate($keys);
        } catch (Throwable $error) {
            yourls_update_option(self::FAILURE_OPTION, ['issuer' => $issuer, 'at' => time()]);
            throw new RuntimeException('Unable to refresh signing keys.', 0, $error);
        }

        // A valid set is authoritative even if it has retired the requested key.
        yourls_update_option(self::OPTION, ['issuer' => $issuer, 'fetched' => $now, 'keys' => $keys]);
        return $parsed[$kid] ?? throw new UnexpectedValueException('Unknown signing key.');
    }

    private static function find(array $keys, string $kid): ?Key
    {
        foreach ($keys as $key) {
            if (($key['kid'] ?? null) === $kid) {
                return self::parseSigningKey($key);
            }
        }
        return null;
    }

    /** @return array<string, Key> */
    private static function validate(array $keys): array
    {
        $parsed = [];
        foreach ($keys as $jwk) {
            $kid = $jwk['kid'] ?? null;
            if (!is_string($kid) || $kid === '' || isset($parsed[$kid])) {
                throw new RuntimeException('Missing or duplicate signing key ID.');
            }
            $parsed[$kid] = self::parseSigningKey($jwk);
        }
        return $parsed;
    }

    private static function parseSigningKey(array $jwk): Key
    {
        if (($jwk['kty'] ?? null) !== 'RSA' || ($jwk['alg'] ?? 'RS256') !== 'RS256'
            || ($jwk['use'] ?? 'sig') !== 'sig') {
            throw new RuntimeException('Invalid signing key metadata.');
        }
        // The JWT decoder accepts non-strict Base64. Check both RSA integers
        // before a malformed key can displace a working one.
        foreach (['n', 'e'] as $field) {
            $value = $jwk[$field] ?? null;
            $bytes = is_string($value) ? JWT::urlsafeB64Decode($value) : '';
            if ($bytes === '' || $bytes[0] === "\0" || !(ord($bytes[-1]) & 1)
                || $bytes === "\x01" || JWT::urlsafeB64Encode($bytes) !== $value) {
                throw new RuntimeException('Invalid RSA signing key.');
            }
        }
        $key = JWK::parseKey($jwk, 'RS256');
        $details = $key === null ? false : openssl_pkey_get_details($key->getKeyMaterial());
        if (($details['bits'] ?? 0) < 2048) {
            throw new RuntimeException('Unusable RSA signing key.');
        }
        return $key;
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
