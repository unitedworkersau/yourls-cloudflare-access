<?php

declare(strict_types=1);

namespace UnitedWorkers\YourlsAccess;

use Firebase\JWT\JWT;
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
        if (
            !preg_match('/\A[a-z0-9][a-z0-9-]{0,62}\.cloudflareaccess\.com\z/', $teamDomain)
            || $teamDomain === 'cf-cloudflare-quicktunnels.cloudflareaccess.com'
            || !preg_match('/\A[a-f0-9]{64}\z/', $audience)
        ) {
            throw new InvalidArgumentException('Invalid Cloudflare Access configuration.');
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
            $claims = JWT::decode($token, $key);
            return AccessClaims::verifiedEmail($claims, $this->issuer, $this->audience);
        } catch (UnexpectedValueException) {
            return new SignInDenied();
        } catch (Throwable $throwable) {
            return new VerificationUnavailable($throwable);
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
