<?php

declare(strict_types=1);

namespace UnitedWorkers\YourlsAccess;

use Firebase\JWT\Key;
use RuntimeException;

final class SigningKeySet
{
    public static function find(array $keys, string $kid): ?Key
    {
        foreach ($keys as $key) {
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
        foreach ($keys as $jwk) {
            $kid = $jwk['kid'] ?? null;
            if (!is_string($kid) || $kid === '' || array_key_exists($kid, $parsed)) {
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
