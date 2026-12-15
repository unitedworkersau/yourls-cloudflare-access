<?php

declare(strict_types=1);

namespace UnitedWorkers\YourlsAccess;

use UnexpectedValueException;

final class AccessClaims
{
    public static function verifiedEmail(\stdClass $payload, string $issuer, string $audience): string
    {
        $claims = (array) $payload
        + [
            'email' => null,
            'iss' => null,
            'type' => null,
            'aud' => null,
            'exp' => null,
            'iat' => null,
            'sub' => null,
        ];
        $now = time();
        if (
            $claims['iss'] !== $issuer
            || $claims['type'] !== 'app'
            || !is_array($claims['aud'])
            || !in_array($audience, $claims['aud'], strict: true)
            || !is_int($claims['exp'])
            || $claims['exp'] <= $now
            || !is_int($claims['iat'])
            || $claims['iat'] > $now
            || !is_string($claims['sub'])
            || $claims['sub'] === ''
            || !is_string($claims['email'])
            || !filter_var($claims['email'], FILTER_VALIDATE_EMAIL)
            // YOURLS renders YOURLS_USER in the menu without escaping.
            || strpbrk($claims['email'], characters: '<>"') !== false
        ) {
            throw new UnexpectedValueException('Invalid Access identity.');
        }

        return $claims['email'];
    }
}
