<?php

declare(strict_types=1);

namespace UnitedWorkers\YourlsAccess;

use Firebase\JWT\JWK;
use Firebase\JWT\JWT;
use Firebase\JWT\Key;
use RuntimeException;

final class RsaSigningKey
{
    public static function parse(array $jwk): Key
    {
        // The JWT decoder accepts non-strict Base64. Check both RSA integers
        // before a malformed key can displace a working one.
        foreach (['n', 'e'] as $field) {
            if (!is_string($jwk[$field] ?? null)) {
                throw new RuntimeException('Missing RSA signing key parameter.');
            }
            $value = $jwk[$field];
            $bytes = JWT::urlsafeB64Decode($value);
            if (
                $bytes === ''
                || $bytes[0] === "\0"
                || !(ord($bytes[-1]) & 1)
                || $bytes === "\x01"
                || JWT::urlsafeB64Encode($bytes) !== $value
            ) {
                throw new RuntimeException('Invalid RSA signing key.');
            }
        }
        $key = JWK::parseKey($jwk, 'RS256');
        if (!$key instanceof Key) {
            throw new RuntimeException('Unsupported RSA signing key.');
        }
        $material = $key->getKeyMaterial();
        if (!$material instanceof \OpenSSLAsymmetricKey) {
            throw new RuntimeException('Invalid RSA signing key material.');
        }
        $details = openssl_pkey_get_details($material);
        if (($details['bits'] ?? 0) < 2048) {
            throw new RuntimeException('Unusable RSA signing key.');
        }
        return $key;
    }
}
