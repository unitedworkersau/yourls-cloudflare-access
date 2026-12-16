<?php

declare(strict_types=1);

namespace UnitedWorkers\YourlsAccess;

final class YourlsKeyStore implements KeyStore
{
    public function read(string $name): array
    {
        // @mago-expect analysis:mixed-assignment
        $value = yourls_get_option($name, []);
        return is_array($value) ? $value : [];
    }

    public function write(string $name, array $value): void
    {
        yourls_update_option($name, $value);
    }
}
