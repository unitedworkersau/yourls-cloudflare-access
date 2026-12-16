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
        // yourls_get_option() keeps a per-request copy. Another request may have refreshed the keys.
        return self::optionValue(yourls_get_db('read-cf_access_keys')->fetchValue('SELECT option_value FROM `'
        . self::optionsTable()
        . '` WHERE option_name = :name LIMIT 1', ['name' => $name]));
    }

    private static function optionValue(mixed $value): mixed
    {
        return is_string($value) ? yourls_maybe_unserialize($value) : false;
    }

    // YOURLS defines the table name at runtime.
    private static function optionsTable(): string
    {
        $table = constant('YOURLS_DB_TABLE_OPTIONS');
        return is_string($table) ? $table : 'yourls_options';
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
        // MySQL lock names are server-wide. Keep them unique per YOURLS database.
        $name =
            'yourls_cf_access_' . substr(hash('sha256', YOURLS_DB_NAME . self::optionsTable()), offset: 0, length: 24);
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
