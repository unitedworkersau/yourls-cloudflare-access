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
    /** @var Closure(string): array{0: int, 1: string|false, 2?: int} */
    private Closure $download;

    /**
     * @param null|Closure(): int $clock
     * @param null|Closure(string): array{0: int, 1: string|false, 2?: int} $download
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
        $now = ($this->clock)();
        $key = SigningKeyCache::lookup($this->store->read(self::OPTION), $issuer, $kid, $now);
        if ($key instanceof Key) {
            return $key;
        }

        // A failed refresh must never replace the last good set or extend its lifetime.
        SigningKeyCache::checkCooldown($this->store->read(self::FAILURE_OPTION), $issuer, $now);
        return $this->store->exclusive(fn(): Key => $this->refresh($issuer, $kid));
    }

    private function refresh(string $issuer, string $kid): Key
    {
        // Another request may have refreshed the keys or recorded a failure while this one waited.
        $now = ($this->clock)();
        $key = SigningKeyCache::lookup($this->store->readFresh(self::OPTION), $issuer, $kid, $now);
        if ($key instanceof Key) {
            return $key;
        }
        SigningKeyCache::checkCooldown($this->store->readFresh(self::FAILURE_OPTION), $issuer, $now);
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
