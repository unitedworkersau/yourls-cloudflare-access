<?php

declare(strict_types=1);

namespace UnitedWorkers\YourlsAccess;

use Closure;
use Firebase\JWT\JWK;
use Firebase\JWT\JWT;
use Firebase\JWT\Key;
use RuntimeException;
use Throwable;
use UnexpectedValueException;

final readonly class SigningKeys
{
    private const string OPTION = 'uwu_cloudflare_access_jwks';
    private const string FAILURE_OPTION = 'uwu_cloudflare_access_jwks_failure';
    private const int TTL = 3600;
    private const int REFRESH_INTERVAL = 60;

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
        $cache = $this->store->read(self::OPTION);
        $now = ($this->clock)();
        if (is_array($cache) && ($cache['issuer'] ?? null) === $issuer
            && is_int($cache['fetched'] ?? null) && is_array($cache['keys'] ?? null)) {
            $age = $now - $cache['fetched'];
            if ($age >= 0 && $age < self::TTL) {
                $key = self::find($cache['keys'], $kid);
                if ($key instanceof \Firebase\JWT\Key) {
                    return $key;
                }
                // Limit extra requests for unknown key IDs during rotation.
                if ($age < self::REFRESH_INTERVAL) {
                    throw new UnexpectedValueException('Unknown signing key.');
                }
            }
        }

        // A failed refresh must never replace the last good set or extend its lifetime.
        $failure = $this->store->read(self::FAILURE_OPTION);
        if (($failure['issuer'] ?? null) === $issuer && is_int($failure['at'] ?? null)
            && $failure['at'] <= $now && $now - $failure['at'] < self::REFRESH_INTERVAL) {
            throw new RuntimeException('Signing key refresh temporarily unavailable.');
        }

        try {
            $keys = $this->fetchKeys($issuer);
            $parsed = self::validate($keys);
        } catch (Throwable $throwable) {
            $this->store->write(self::FAILURE_OPTION, ['issuer' => $issuer, 'at' => ($this->clock)()]);
            throw new RuntimeException('Unable to refresh signing keys.', 0, $throwable);
        }

        // The validated set is authoritative for this request even if it isn't cached.
        $this->store->write(self::OPTION, ['issuer' => $issuer, 'fetched' => $now, 'keys' => $keys]);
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
        $details = $key instanceof \Firebase\JWT\Key ? openssl_pkey_get_details($key->getKeyMaterial()) : false;
        if (($details['bits'] ?? 0) < 2048) {
            throw new RuntimeException('Unusable RSA signing key.');
        }
        return $key;
    }

    private static function httpGet(string $url): array
    {
        $curl = curl_init($url);
        curl_setopt_array($curl, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_CONNECTTIMEOUT => 2,
            CURLOPT_TIMEOUT => 5,
            CURLOPT_MAXFILESIZE => 131072,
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
        $keys = json_decode($body, true, 12, JSON_THROW_ON_ERROR)['keys'] ?? null;
        if (!is_array($keys) || !$keys || !array_is_list($keys)) {
            throw new RuntimeException('Invalid signing keys.');
        }
        return $keys;
    }
}
