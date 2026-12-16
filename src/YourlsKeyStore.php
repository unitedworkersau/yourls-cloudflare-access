<?php

declare(strict_types=1);

namespace UnitedWorkers\YourlsAccess;

use Closure;
use Throwable;

final class YourlsKeyStore implements KeyStore
{
    private const int LOCK_TIMEOUT = 5;

    public function read(string $name): mixed
    {
        return yourls_get_option($name);
    }

    public function readFresh(string $name): mixed
    {
        // Drop the per-request copy: another request may have refreshed the keys.
        yourls_get_db('read-cf_access_keys')->delete_option($name);
        return yourls_get_option($name);
    }

    public function write(string $name, array $value): void
    {
        // An unchanged row (including a concurrent refresh) also returns false.
        if (!yourls_update_option($name, $value)) {
            yourls_debug_log("Cloudflare Access could not confirm the update to {$name}.");
        }
    }

    public function exclusive(Closure $work): mixed
    {
        $db = yourls_get_db('write-cf_access_lock');
        // MySQL lock names are server-wide. Keep them unique per YOURLS site.
        $name = 'yourls_cf_access_' . substr(hash('sha256', yourls_get_yourls_site()), offset: 0, length: 24);
        try {
            $locked =
                (int) $db->fetchValue('SELECT GET_LOCK(:name, :timeout)', [
                    'name' => $name,
                    'timeout' => self::LOCK_TIMEOUT,
                ]) === 1;
        } catch (Throwable) {
            // Without a lock, concurrent requests may each download the keys. Verification is unaffected.
            $locked = false;
        }
        try {
            return $work();
        } finally {
            if ($locked) {
                try {
                    $db->fetchValue('SELECT RELEASE_LOCK(:name)', ['name' => $name]);
                } catch (Throwable) {
                    yourls_debug_log(
                        'Cloudflare Access could not release its key refresh lock. MySQL releases it when the connection closes.',
                    );
                }
            }
        }
    }
}
