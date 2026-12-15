<?php

declare(strict_types=1);

namespace UnitedWorkers\YourlsAccess;

use Firebase\JWT\Key;
use RuntimeException;

final class SigningKeySet
{
    public static function find(array $keys, string $kid): ?Key
    {
        foreach (array_filter($keys, is_array(...)) as $key) {
            if (($key['kid'] ?? null) === $kid) {
                return self::parseSigningKey($key);
            }
        }
        return null;
    }

    /** @return array<string, Key> */
    public static function validate(array $keys): array
    {
        $parsed = [];
        foreach (array_keys($keys) as $index) {
            if (!is_array($keys[$index]) || !is_string($keys[$index]['kid'] ?? null)) {
                throw new RuntimeException('Invalid signing key.');
            }
            $jwk = $keys[$index];
            $kid = $jwk['kid'];
            if ($kid === '' || array_key_exists($kid, $parsed)) {
                throw new RuntimeException('Missing or duplicate signing key ID.');
            }
            $parsed[$kid] = self::parseSigningKey($jwk);
        }
        return $parsed;
    }

    private static function parseSigningKey(array $jwk): Key
    {
        if (
            ($jwk['kty'] ?? null) !== 'RSA'
            || ($jwk['alg'] ?? 'RS256') !== 'RS256'
            || ($jwk['use'] ?? 'sig') !== 'sig'
        ) {
            throw new RuntimeException('Invalid signing key metadata.');
        }
        return RsaSigningKey::parse($jwk);
    }
}
