<?php

declare(strict_types=1);

namespace UnitedWorkers\YourlsAccess;

use Firebase\JWT\JWT;
use InvalidArgumentException;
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

    public function verifyAndGetEmail(#[\SensitiveParameter] string $token): string
    {
        $parts = [];
        // Read only the key selector before verification. The issuer is always local configuration.
        if (
            strlen($token) > 16_384
            || !preg_match('/\A([A-Za-z0-9_-]+)\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\z/', $token, $parts)
        ) {
            throw new UnexpectedValueException('Malformed assertion.');
        }
        $kid = self::keyId(json_decode(JWT::urlsafeB64Decode($parts[1])));
        $claims = JWT::decode($token, $this->signingKeys->resolve($this->issuer, $kid));
        return AccessClaims::verifiedEmail($claims, $this->issuer, $this->audience);
    }

    private static function keyId(mixed $header): string
    {
        if (($header->alg ?? null) !== 'RS256' || !is_string($header->kid ?? null) || $header->kid === '') {
            throw new UnexpectedValueException('Invalid assertion header.');
        }
        return $header->kid;
    }
}
