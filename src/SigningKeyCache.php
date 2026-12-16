<?php

declare(strict_types=1);

namespace UnitedWorkers\YourlsAccess;

use Firebase\JWT\JWK;
use Firebase\JWT\Key;
use RuntimeException;
use Throwable;

// Owns the stored signing-key set and the last failed refresh: their format, the set lifetime,
// the refresh interval and the refresh cooldown.
final readonly class SigningKeyCache
{
    public const string OPTION = 'uwu_cloudflare_access_jwks';
    public const string FAILURE_OPTION = 'uwu_cloudflare_access_jwks_failure';
    private const int SET_LIFETIME = 3600;
    private const int REFRESH_INTERVAL = 60;
    private const int REFRESH_COOLDOWN = 60;

    public function __construct(
        private KeyStore $store,
    ) {}

    /**
     * The cached key, or null when a refresh is due.
     *
     * @throws UnknownSigningKey when the set is younger than the refresh interval
     * @throws RuntimeException during the refresh cooldown
     */
    public function key(string $issuer, string $kid, int $now): ?Key
    {
        $key = self::fresh($this->store->read(self::OPTION), $issuer, $kid, $now);
        if (!$key instanceof Key) {
            // A failed refresh must never replace the last good set or extend its lifetime.
            self::checkCooldown($this->store->read(self::FAILURE_OPTION), $issuer, $now);
        }
        return $key;
    }

    public function remember(string $issuer, array $keys, int $fetched): void
    {
        $this->save(self::OPTION, ['issuer' => $issuer, 'fetched' => $fetched, 'keys' => $keys]);
    }

    public function rememberFailure(string $issuer, int $at): void
    {
        $this->save(self::FAILURE_OPTION, ['issuer' => $issuer, 'at' => $at]);
    }

    private static function fresh(mixed $set, string $issuer, string $kid, int $now): ?Key
    {
        if (!is_array($set)) {
            return null;
        }
        $age = self::age($set, $issuer, 'fetched', $now);
        $keys = $age < self::SET_LIFETIME ? self::parse($set) : null;
        if ($keys === null) {
            return null;
        }
        $key = $keys[$kid] ?? null;
        // Limit extra downloads for unknown key IDs during rotation.
        if (!$key instanceof Key && $age < self::REFRESH_INTERVAL) {
            throw new UnknownSigningKey();
        }
        return $key;
    }

    /**
     * A corrupt stored set counts as absent, so the next request refreshes it
     * instead of failing until the set lifetime ends.
     *
     * @return null|array<string, Key>
     */
    private static function parse(array $set): ?array
    {
        try {
            return JWK::parseKeySet($set, 'RS256');
        } catch (Throwable) {
            return null;
        }
    }

    private static function checkCooldown(mixed $failure, string $issuer, int $now): void
    {
        if (is_array($failure) && self::age($failure, $issuer, 'at', $now) < self::REFRESH_COOLDOWN) {
            throw new RuntimeException('Signing key refresh temporarily unavailable.');
        }
    }

    // A storage error must not turn a good download into an outage or hide why a download failed.
    private function save(string $name, array $value): void
    {
        try {
            $this->store->write($name, $value);
        } catch (Throwable $throwable) {
            error_log("YOURLS Cloudflare Access could not store {$name}: " . $throwable::class);
        }
    }

    // Treats a record from another issuer, or with a time outside 0..now, as infinitely old.
    private static function age(array $entry, string $issuer, string $field, int $now): int
    {
        $time = filter_var($entry[$field] ?? null, FILTER_VALIDATE_INT, [
            'options' => ['min_range' => 0, 'max_range' => $now],
        ]);
        return ($entry['issuer'] ?? null) === $issuer && is_int($time) ? $now - $time : PHP_INT_MAX;
    }
}
