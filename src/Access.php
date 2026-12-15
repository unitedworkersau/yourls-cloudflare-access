<?php

declare(strict_types=1);

namespace UnitedWorkers\YourlsAccess;

use Firebase\JWT\JWT;
use InvalidArgumentException;
use UnexpectedValueException;

final class Access
{
    private readonly string $issuer;

    public function __construct(
        string $teamDomain,
        private readonly string $audience,
        private readonly SigningKeys $signingKeys = new SigningKeys(),
    ) {
        if (!preg_match('/\A[a-z0-9][a-z0-9-]{0,62}\.cloudflareaccess\.com\z/', $teamDomain)
            || $teamDomain === 'cf-cloudflare-quicktunnels.cloudflareaccess.com'
            || !preg_match('/\A[a-f0-9]{64}\z/', $audience)) {
            throw new InvalidArgumentException('Invalid Cloudflare Access configuration.');
        }

        $this->issuer = 'https://' . $teamDomain;
    }

    public function verifyAndGetEmail(string $token): string
    {
        // Read only the key selector before verification. The issuer is always local configuration.
        if (strlen($token) > 16384 || !preg_match('/\A([A-Za-z0-9_-]+)\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\z/', $token, $parts)) {
            throw new UnexpectedValueException('Malformed assertion.');
        }
        $header = json_decode(JWT::urlsafeB64Decode($parts[1]));
        $kid = $header->kid ?? null;
        if (($header->alg ?? null) !== 'RS256' || !is_string($kid) || $kid === '') {
            throw new UnexpectedValueException('Invalid assertion header.');
        }

        $claims = JWT::decode($token, $this->signingKeys->resolve($this->issuer, $kid));
        $email = $claims->email ?? null;
        $now = time();
        if (($claims->iss ?? null) !== $this->issuer
            || ($claims->type ?? null) !== 'app'
            || !is_array($claims->aud ?? null)
            || !in_array($this->audience, $claims->aud, true)
            || !is_int($claims->exp ?? null) || $claims->exp <= $now
            || !is_int($claims->iat ?? null) || $claims->iat > $now
            || !is_string($claims->sub ?? null) || $claims->sub === ''
            || !is_string($email) || !filter_var($email, FILTER_VALIDATE_EMAIL)
            // YOURLS renders YOURLS_USER in the menu without escaping.
            || strpbrk($email, '<>"') !== false) {
            throw new UnexpectedValueException('Invalid Access identity.');
        }

        return $email;
    }
}
