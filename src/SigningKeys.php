<?php

declare(strict_types=1);

namespace UnitedWorkers\YourlsAccess;

use Closure;
use Firebase\JWT\Key;
use RuntimeException;
use Throwable;

final readonly class SigningKeys
{
    private SigningKeyCache $cache;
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
        $this->cache = new SigningKeyCache($store);
        $this->clock = $clock ?? \time(...);
        $this->download = $download ?? SigningKeyDownload::httpGet(...);
    }

    public function resolve(string $issuer, string $kid): Key
    {
        // Reads inside exclusive() see what other requests stored while this one waited.
        return (
            $this->cache->key($issuer, $kid, ($this->clock)()) ?? $this->store->exclusive(
                fn(): Key => $this->cache->key($issuer, $kid, ($this->clock)()) ?? $this->refresh($issuer, $kid),
            )
        );
    }

    private function refresh(string $issuer, string $kid): Key
    {
        $now = ($this->clock)();
        try {
            $keys = SigningKeyDownload::fetch($this->download, $issuer);
            $parsed = SigningKeySet::validate($keys);
        } catch (Throwable $throwable) {
            $this->cache->rememberFailure($issuer, ($this->clock)());
            throw new RuntimeException('Unable to refresh signing keys.', 0, $throwable);
        }

        // The validated set is authoritative for this request even if it isn't stored.
        $this->cache->remember($issuer, $keys, $now);
        return $parsed[$kid] ?? throw new UnknownSigningKey();
    }
}
