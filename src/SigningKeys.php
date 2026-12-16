<?php

declare(strict_types=1);

namespace UnitedWorkers\YourlsAccess;

use Closure;
use Firebase\JWT\Key;
use RuntimeException;
use Throwable;

final readonly class SigningKeys
{
    private const string OPTION = 'uwu_cloudflare_access_jwks';
    private const string FAILURE_OPTION = 'uwu_cloudflare_access_jwks_failure';

    /** @var Closure(): int */
    private Closure $clock;
    /** @var Closure(string): array{int, string|false} */
    private Closure $download;

    /**
     * @param null|Closure(): int $clock
     * @param null|Closure(string): array{int, string|false} $download
     */
    public function __construct(
        private KeyStore $store = new YourlsKeyStore(),
        ?Closure $clock = null,
        ?Closure $download = null,
    ) {
        $this->clock = $clock ?? \time(...);
        $this->download = $download ?? SigningKeyDownload::httpGet(...);
    }

    public function resolve(string $issuer, string $kid): Key
    {
        $key = $this->cached($issuer, $kid, $this->store->read(...));
        // Check again under the lock: another request may have refreshed the keys or failed meanwhile.
        return $key ?? $this->store->exclusive(
            fn(): Key => $this->cached($issuer, $kid, $this->store->readFresh(...)) ?? $this->refresh($issuer, $kid),
        );
    }

    /** @param Closure(string): mixed $read */
    private function cached(string $issuer, string $kid, Closure $read): ?Key
    {
        $now = ($this->clock)();
        $key = SigningKeyCache::lookup($read(self::OPTION), $issuer, $kid, $now);
        if ($key instanceof Key) {
            return $key;
        }
        // A failed refresh must never replace the last good set or extend its lifetime.
        SigningKeyCache::checkCooldown($read(self::FAILURE_OPTION), $issuer, $now);
        return null;
    }

    private function refresh(string $issuer, string $kid): Key
    {
        $now = ($this->clock)();
        try {
            $keys = SigningKeyDownload::fetch($this->download, $issuer);
            $parsed = SigningKeySet::validate($keys);
        } catch (Throwable $throwable) {
            $this->save(self::FAILURE_OPTION, ['issuer' => $issuer, 'at' => ($this->clock)()]);
            throw new RuntimeException('Unable to refresh signing keys.', 0, $throwable);
        }

        // The validated set is authoritative for this request even if it isn't cached.
        $this->save(self::OPTION, ['issuer' => $issuer, 'fetched' => $now, 'keys' => $keys]);
        return $parsed[$kid] ?? throw new UnknownSigningKey();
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
}
