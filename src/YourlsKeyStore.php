<?php

declare(strict_types=1);

namespace UnitedWorkers\YourlsAccess;

final class YourlsKeyStore implements KeyStore
{
    public function read(string $name): mixed
    {
        return yourls_get_option($name);
    }

    public function write(string $name, array $value): void
    {
        // An unchanged row (including a concurrent refresh) also returns false.
        if (!yourls_update_option($name, $value)) {
            yourls_debug_log("Cloudflare Access could not confirm the update to {$name}.");
        }
    }
}
