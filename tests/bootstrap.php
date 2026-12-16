<?php

declare(strict_types=1);

use UnitedWorkers\YourlsAccess\KeyFixture;
use UnitedWorkers\YourlsAccess\SigningKeyCache;

if (PHP_SAPI !== 'cli') {
    exit();
}

function refuseNetwork(): never
{
    throw new LogicException('Tests must not reach the network.');
}

/** @param array{core: string, team: string, audience: string, jwk: array<string, string>, token: string, rotated: string} $site */
function bootstrapYourls(array $site, string $case = 'admin'): void
{
    ['core' => $core, 'team' => $team, 'audience' => $audience] = $site;
    define('YOURLS_ABSPATH', $core);
    define('YOURLS_INC', $core . '/includes');
    define('YOURLS_PRIVATE', value: $case !== 'public mode');
    define('YOURLS_SITE', value: 'https://example.org');
    define('YOURLS_COOKIEKEY', bin2hex(random_bytes(32)));
    if ($case !== 'unconfigured') {
        define('YOURLS_CF_ACCESS_TEAM_DOMAIN', $team);
    }
    if ($case !== 'unconfigured' && $case !== 'half-set settings') {
        define('YOURLS_CF_ACCESS_AUD', $case === 'invalid audience setting' ? [] : $audience);
    }
    $_SERVER['SERVER_PROTOCOL'] = 'HTTP/1.1';
    $_SERVER['HTTPS'] = 'on';
    require YOURLS_INC . '/functions-plugins.php';
    require YOURLS_INC . '/functions.php';
    require YOURLS_INC . '/functions-links.php';
    require YOURLS_INC . '/functions-auth.php';
    require YOURLS_INC . '/functions-options.php';
    require YOURLS_INC . '/functions-http.php';

    yourls_add_filter('shunt_option_defer_md5_warning', static fn() => false);
    yourls_add_filter('shunt_yourls_http_request', function_name: 'refuseNetwork');

    // Prime options inside each request so a slow test run cannot age the parent's stored set.
    // An empty failure record keeps the Refresh path from reading the database.
    require_once __DIR__ . '/../vendor/autoload.php';
    require_once __DIR__ . '/KeyFixture.php';
    $fixture = new KeyFixture($team, [$site['jwk']]);
    if ($case === 'failed refresh') {
        // Past the Refresh interval, so an unknown Key ID triggers a Refresh.
        $fixture->now -= 60;
    }
    if (!is_string($fixture->verifier($audience)->verify($site['token']))) {
        throw new LogicException('Cannot prime signing keys.');
    }
    foreach ($fixture->snapshot() + [SigningKeyCache::FAILURE_OPTION => []] as $name => $value) {
        yourls_add_filter('shunt_option_' . $name, static function () use ($case, $value) {
            if ($case === 'storage failure') {
                throw new UnexpectedValueException('Unreadable option.');
            }
            return $value;
        });
    }
}
