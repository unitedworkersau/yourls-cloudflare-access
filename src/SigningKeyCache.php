<?php

declare(strict_types=1);

namespace UnitedWorkers\YourlsAccess;

use Firebase\JWT\JWK;
use Firebase\JWT\Key;
use RuntimeException;
use Throwable;

final readonly class SigningKeyCache
{
    public const string SET_OPTION = 'uwu_cloudflare_access_jwks';
    public const string FAILURE_OPTION = 'uwu_cloudflare_access_jwks_failure';
    private const int SET_LIFETIME = 3600;
    private const int REFRESH_INTERVAL = 60;
    private const int REFRESH_COOLDOWN = 60;

    public function __construct(
        private KeyStore $store,
    ) {}

    /**
     * @throws UnknownSigningKey when the set is younger than the refresh interval
     * @throws RuntimeException during the refresh cooldown
     */
    public function storedKey(string $issuer, string $kid, int $now): ?Key
    {
        $set = $this->store->read(self::SET_OPTION);
        $age = self::age($set, $issuer, 'fetched', $now);
        $keys = $age < self::SET_LIFETIME ? self::parseStored($set) : [];
        if (array_key_exists($kid, $keys)) {
            return $keys[$kid];
        }
        // Limit extra downloads for unknown key IDs during rotation.
        if ($keys !== [] && $age < self::REFRESH_INTERVAL) {
            throw new UnknownSigningKey();
        }
        // A failed refresh must never replace the last good set or extend its lifetime.
        if (self::age($this->store->read(self::FAILURE_OPTION), $issuer, 'at', $now) < self::REFRESH_COOLDOWN) {
            throw new RuntimeException('Signing key refresh temporarily unavailable.');
        }
        return null;
    }

    /** @return array<string, Key> */
    public static function parse(array $keys): array
    {
        return JWK::parseKeySet(['keys' => $keys], 'RS256');
    }

    public function remember(string $issuer, array $keys, int $downloaded): void
    {
        $this->save(self::SET_OPTION, ['issuer' => $issuer, 'fetched' => $downloaded, 'keys' => $keys]);
    }

    public function rememberFailure(string $issuer, int $at): void
    {
        $this->save(self::FAILURE_OPTION, ['issuer' => $issuer, 'at' => $at]);
    }

    /**
     * A corrupt stored set counts as absent, so the next request refreshes it
     * instead of failing until the set lifetime ends.
     *
     * @return array<string, Key>
     */
    private static function parseStored(array $set): array
    {
        try {
            return is_array($set['keys'] ?? null) ? self::parse($set['keys']) : [];
        } catch (Throwable) {
            return [];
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

    private static function age(array $record, string $issuer, string $field, int $now): int
    {
        if (
            ($record['issuer'] ?? null) !== $issuer
            || !is_int($record[$field] ?? null)
            || $record[$field] < 0
            || $record[$field] > $now
        ) {
            return PHP_INT_MAX;
        }
        return $now - $record[$field];
    }
}
