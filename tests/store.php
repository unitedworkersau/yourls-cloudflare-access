<?php

declare(strict_types=1);

// Tests YourlsKeyStore against the YOURLS database, through YOURLS's own connection.
// Everything runs inside one transaction that is rolled back, so the database is left
// unchanged. If the process dies, MariaDB discards the uncommitted work.

use UnitedWorkers\YourlsAccess\YourlsKeyStore;

if (PHP_SAPI !== 'cli') {
    exit();
}

// YOURLS ends the request with an HTML error page when it cannot connect. Report that plainly.
register_shutdown_function(static function (): void {
    if (defined('UWU_CF_ACCESS_STORE_TEST_CONNECTED')) {
        return;
    }
    $reason = trim(strip_tags((string) ob_get_clean()));
    fwrite(STDERR, data: "Database couldn't connect. Run the tests inside DDEV.\n{$reason}\n");
    exit(1);
});
$root = getenv('YOURLS_ROOT');
ob_start();
require_once (is_string($root) ? $root : dirname(__DIR__, levels: 4)) . '/includes/load-yourls.php';
ob_end_clean();
define('UWU_CF_ACCESS_STORE_TEST_CONNECTED', value: true);
require_once __DIR__ . '/../vendor/autoload.php';

// This is an assertion result, not a behavior switch.
// @mago-expect lint:no-boolean-flag-parameter
function pass(bool $ok, string $name): void
{
    if (!$ok) {
        throw new RuntimeException("Failed: {$name}");
    }
    echo "PASS {$name}\n";
}

$name = 'uwu_cloudflare_access_test_jwks';
$table = (string) constant('YOURLS_DB_TABLE_OPTIONS');
$db = yourls_get_db('write-cf_access_test');
$store = new YourlsKeyStore();
$db->beginTransaction();
try {
    $store->write($name, ['set' => 1]);
    $store->write($name, ['set' => 1]);
    pass(
        $store->read($name) === ['set' => 1],
        name: 'key store reads its write, and an unchanged write does not throw',
    );

    // Another request stores a newer set after this request read the option.
    $db->fetchAffected("UPDATE {$table} SET option_value = :value WHERE option_name = :name", [
        'value' => serialize(['set' => 2]),
        'name' => $name,
    ]);
    $held = null;
    $seen = $store->exclusive(static function () use ($store, $name, $db, &$held): bool {
        $held = (int) $db->fetchValue('SELECT IS_USED_LOCK(:lock) = CONNECTION_ID()', ['lock' => lockName()]);
        return $store->read($name) === ['set' => 2];
    });
    pass($held === 1, name: 'refreshes hold the database lock');
    pass($seen, name: 'reads inside the lock see what another request stored');
    pass(
        (int) $db->fetchValue('SELECT IS_FREE_LOCK(:lock)', ['lock' => lockName()]) === 1,
        name: 'the lock is released afterwards',
    );
} finally {
    $db->rollBack();
}
pass((int) $db->fetchValue("SELECT COUNT(*) FROM {$table} WHERE option_name = :name", [
    'name' => $name,
]) === 0, name: 'the key store test leaves the database unchanged');

function lockName(): string
{
    return 'yourls_cf_access_' . substr(hash('sha256', yourls_get_yourls_site()), offset: 0, length: 24);
}
