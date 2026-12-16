<?php

declare(strict_types=1);

namespace UnitedWorkers\YourlsAccess;

use Firebase\JWT\JWT;
use Firebase\JWT\Key;
use InvalidArgumentException;
use Throwable;
use UnexpectedValueException;

final readonly class Access
{
    private string $issuer;

    public function __construct(
        string $teamDomain,
        private string $audience,
        private SigningKeys $signingKeys = new SigningKeys(),
    ) {
        if (!preg_match('/\A[a-z0-9][a-z0-9-]{0,62}\.cloudflareaccess\.com\z/', $teamDomain)) {
            throw new InvalidArgumentException(
                'YOURLS_CF_ACCESS_TEAM_DOMAIN must be a *.cloudflareaccess.com team domain.',
            );
        }
        if ($teamDomain === 'cf-cloudflare-quicktunnels.cloudflareaccess.com') {
            throw new InvalidArgumentException(
                'YOURLS_CF_ACCESS_TEAM_DOMAIN must be a *.cloudflareaccess.com team domain, not the Quick Tunnel domain.',
            );
        }
        if (!preg_match('/\A[a-f0-9]{64}\z/', $audience)) {
            throw new InvalidArgumentException(
                'YOURLS_CF_ACCESS_AUD must be the application audience tag: 64 lowercase hex characters.',
            );
        }

        $this->issuer = 'https://' . $teamDomain;
    }

    public function verify(#[\SensitiveParameter] string $token): string|SignInDenied|VerificationUnavailable
    {
        $parts = [];
        if (
            strlen($token) > 16_384
            || !preg_match('/\A([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)\.[A-Za-z0-9_-]+\z/', $token, $parts)
        ) {
            return new SignInDenied();
        }

        // Invalid JSON and OpenSSL failures can both raise DomainException in the decoder.
        $kid = self::keyId(json_decode(JWT::urlsafeB64Decode($parts[1])));
        if ($kid === null || !json_decode(JWT::urlsafeB64Decode($parts[2])) instanceof \stdClass) {
            return new SignInDenied();
        }

        try {
            $key = $this->signingKeys->resolve($this->issuer, $kid);
        } catch (UnknownSigningKey) {
            return new SignInDenied();
        } catch (Throwable $throwable) {
            return new VerificationUnavailable($throwable);
        }

        try {
            $claims = self::decode($token, $key);
            return AccessClaims::verifiedEmail($claims, $this->issuer, $this->audience);
        } catch (UnexpectedValueException) {
            return new SignInDenied();
        } catch (Throwable $throwable) {
            return new VerificationUnavailable($throwable);
        }
    }

    // php-jwt applies leeway to nbf, iat and exp. AccessClaims still rejects any expired token.
    private static function decode(#[\SensitiveParameter] string $token, Key $key): \stdClass
    {
        // Both settings are global to php-jwt. Use the real clock and restore them afterwards.
        [$leeway, $timestamp] = [JWT::$leeway, JWT::$timestamp];
        [JWT::$leeway, JWT::$timestamp] = [AccessClaims::CLOCK_SKEW, null];
        try {
            return JWT::decode($token, $key);
        } finally {
            [JWT::$leeway, JWT::$timestamp] = [$leeway, $timestamp];
        }
    }

    private static function keyId(mixed $header): ?string
    {
        if (!$header instanceof \stdClass) {
            return null;
        }
        $header = (array) $header + ['alg' => null, 'kid' => null];
        if ($header['alg'] !== 'RS256' || !is_string($header['kid']) || $header['kid'] === '') {
            return null;
        }
        return $header['kid'];
    }
}
