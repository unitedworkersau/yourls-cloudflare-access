<?php

declare(strict_types=1);

use UnitedWorkers\YourlsAccess\KeyFixture;

if (PHP_SAPI !== 'cli') {
    exit();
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
    define('YOURLS_CF_ACCESS_TEAM_DOMAIN', $team);
    if ($case !== 'unconfigured') {
        define('YOURLS_CF_ACCESS_AUD', $case === 'invalid audience setting' ? [] : $audience);
    }
    $_SERVER['SERVER_PROTOCOL'] = 'HTTP/1.1';
    $_SERVER['HTTPS'] = 'on';
    require YOURLS_INC . '/functions-plugins.php';
    require YOURLS_INC . '/functions.php';
    require YOURLS_INC . '/functions-links.php';
    require YOURLS_INC . '/functions-auth.php';
    require YOURLS_INC . '/functions-options.php';

    yourls_add_filter('shunt_option_defer_md5_warning', static fn() => false);

    // Prime options inside each request so a slow test run cannot age the parent's cache.
    require_once __DIR__ . '/../vendor/autoload.php';
    require_once __DIR__ . '/KeyFixture.php';
    $fixture = new KeyFixture($team, [$site['jwk']]);
    $access = $fixture->verifier($audience);
    if ($case === 'key outage') {
        $fixture->now -= 60;
    }
    $access->verifyAndGetEmail($site['token']);
    if ($case === 'key outage') {
        $fixture->now += 60;
        $fixture->status = 503;
        try {
            $access->verifyAndGetEmail($site['rotated']);
            throw new LogicException('Expected refresh to fail.');
        } catch (UnexpectedValueException $error) {
            throw $error;
        } catch (RuntimeException $failure) {
            if (!$failure->getPrevious() instanceof Throwable) {
                throw $failure;
            }

            // The request will encounter the cooldown recorded by this refresh.
        }
    }
    foreach ($fixture->snapshot() as $name => $value) {
        yourls_add_filter('shunt_option_' . $name, static fn() => $value);
    }
}
