<?php

declare(strict_types=1);

namespace UnitedWorkers\YourlsAccess;

use Firebase\JWT\Key;
use RuntimeException;
use UnexpectedValueException;

final class SigningKeyCache
{
    private const int TTL = 3600;
    private const int REFRESH_INTERVAL = 60;

    public static function lookup(mixed $cache, string $issuer, string $kid, int $now): ?Key
    {
        if (!is_array($cache) || !is_array($cache['keys'] ?? null)) {
            return null;
        }
        $age = self::age($cache, $issuer, 'fetched', $now);
        if ($age >= self::TTL) {
            return null;
        }
        $key = SigningKeySet::find($cache['keys'], $kid);
        // Limit extra requests for unknown key IDs during rotation.
        if (!$key instanceof Key && $age < self::REFRESH_INTERVAL) {
            throw new UnexpectedValueException('Unknown signing key.');
        }
        return $key;
    }

    public static function checkCooldown(mixed $failure, string $issuer, int $now): void
    {
        if (is_array($failure) && self::age($failure, $issuer, 'at', $now) < self::REFRESH_INTERVAL) {
            throw new RuntimeException('Signing key refresh temporarily unavailable.');
        }
    }

    private static function age(array $entry, string $issuer, string $field, int $now): int
    {
        if (
            ($entry['issuer'] ?? null) !== $issuer
            || !is_int($entry[$field] ?? null)
            || $entry[$field] > $now
            || $entry[$field] < 0
        ) {
            return PHP_INT_MAX;
        }
        return $now - $entry[$field];
    }
}
