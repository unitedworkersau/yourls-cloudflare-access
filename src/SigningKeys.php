<?php

declare(strict_types=1);

namespace UnitedWorkers\YourlsAccess;

use Closure;
use Firebase\JWT\Key;
use RuntimeException;
use Throwable;
use UnexpectedValueException;

final readonly class SigningKeys
{
    private const string OPTION = 'uwu_cloudflare_access_jwks';
    private const string FAILURE_OPTION = 'uwu_cloudflare_access_jwks_failure';

    private Closure $clock;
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
        $this->download = $download ?? self::httpGet(...);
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
        try {
            $keys = $this->fetchKeys($issuer);
            $parsed = SigningKeySet::validate($keys);
        } catch (Throwable $throwable) {
            $this->store->write(self::FAILURE_OPTION, ['issuer' => $issuer, 'at' => ($this->clock)()]);
            throw new RuntimeException('Unable to refresh signing keys.', 0, $throwable);
        }

        // The validated set is authoritative for this request even if it isn't cached.
        $this->store->write(self::OPTION, ['issuer' => $issuer, 'fetched' => $now, 'keys' => $keys]);
        return $parsed[$kid] ?? throw new UnexpectedValueException('Unknown signing key.');
    }

    private static function httpGet(string $url): array
    {
        $curl = curl_init($url);
        curl_setopt_array($curl, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_CONNECTTIMEOUT => 2,
            CURLOPT_TIMEOUT => 5,
            CURLOPT_MAXFILESIZE => 131_072,
        ]);
        $body = curl_exec($curl);
        return [curl_getinfo($curl, CURLINFO_RESPONSE_CODE), $body];
    }

    private function fetchKeys(string $issuer): array
    {
        [$status, $body] = ($this->download)($issuer . '/cdn-cgi/access/certs');
        if (!is_string($body) || $status !== 200) {
            throw new RuntimeException('Unable to fetch signing keys.');
        }
        $keys = json_decode($body, associative: true, depth: 12, flags: JSON_THROW_ON_ERROR)['keys'] ?? null;
        if (!is_array($keys) || !$keys || !array_is_list($keys)) {
            throw new RuntimeException('Invalid signing keys.');
        }
        return $keys;
    }
}
