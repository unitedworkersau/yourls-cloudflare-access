<?php

declare(strict_types=1);

namespace UnitedWorkers\YourlsAccess;

use RuntimeException;

final class AccessSettings
{
    public static function access(?SigningKeys $keys = null): Access
    {
        if (!defined('YOURLS_PRIVATE') || YOURLS_PRIVATE !== true) {
            throw new RuntimeException('YOURLS_PRIVATE must be true.');
        }
        return new Access(
            self::setting('YOURLS_CF_ACCESS_TEAM_DOMAIN'),
            self::setting('YOURLS_CF_ACCESS_AUD'),
            $keys ?? new SigningKeys(),
        );
    }

    private static function setting(string $name): string
    {
        if (!defined($name)) {
            throw new RuntimeException("{$name} is not defined.");
        }
        // @mago-expect analysis:mixed-assignment
        $value = constant($name);
        if (!is_string($value)) {
            throw new RuntimeException("{$name} must be a string.");
        }
        return $value;
    }
}
