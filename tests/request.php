<?php

declare(strict_types=1);

use function UnitedWorkers\YourlsAccess\authenticate;

// Each case runs in its own process because YOURLS stores the current user
// in a constant and the authentication handler terminates failed requests.
if (PHP_SAPI !== 'cli') {
    exit();
}

require __DIR__ . '/bootstrap.php';
$input = stream_get_contents(STDIN);
if ($input === false) {
    throw new RuntimeException('Cannot read request fixture.');
}
// The parent process serializes this fixture in tests/run.php.
/** @var array{site: array{core: string, team: string, audience: string, jwk: array<string, string>, token: string, rotated: string}, case: string, tools: array} $request */
$request = json_decode($input, associative: true, depth: 16, flags: JSON_THROW_ON_ERROR);
['site' => $site, 'case' => $case] = $request;

// Record the option calls uninstall.php makes. YOURLS's own need a database.
if ($case === 'deactivate') {
    function yourls_delete_option(string $name): bool
    {
        echo "deleted {$name}\n";
        return true;
    }

    function yourls_update_option(string $name, mixed $value): bool
    {
        echo "set {$name} to " . get_debug_type($value) . "\n";
        return true;
    }

    define('YOURLS_ABSPATH', $site['core']);
    // Signing in to the admin through this plugin loaded Composer's autoloader.
    require __DIR__ . '/../vendor/autoload.php';
    require __DIR__ . '/../uninstall.php';
    exit();
}
$yourls_user_passwords = [];
$fixture = bootstrapYourls($site, $case);
$token = $site['token'];

// Tools defines YOURLS_ADMIN itself when rendering the installed page.
if ($case !== 'tools') {
    define(match ($case) {
        'stats' => 'YOURLS_INFOS',
        'api signature' => 'YOURLS_API',
        default => 'YOURLS_ADMIN',
    }, value: true);
}

if ($case === 'activate' || $case === 'refuse activation') {
    function yourls_debug_log(string $message): string
    {
        return $message;
    }

    yourls_do_action('plugins_loaded');
    if ($case === 'activate') {
        $_SERVER['HTTP_CF_ACCESS_JWT_ASSERTION'] = $token;
    }
    $result = yourls_include_file_sandbox(__DIR__ . '/../plugin.php');
    if ($result !== true) {
        fwrite(STDERR, (string) $result);
    }
    echo $result === true ? 'activated' : 'refused';
    exit();
}

require __DIR__ . '/../plugin.php';
yourls_do_action('plugins_loaded');
if ($case === 'tools') {
    define('YOURLS_CONFIGFILE', __DIR__ . '/tools/config.php');
    $_SERVER['HTTP_USER_AGENT'] = 'YOURLS test';
    $_SERVER['HTTP_CF_ACCESS_JWT_ASSERTION'] = $token;
    require __DIR__ . '/tools/variants.php';
    require $site['core'] . '/admin/tools.php';
    exit();
}

if (yourls_is_API()) {
    $yourls_user_passwords = ['api-service' => 'fixture'];
    // YOURLS reads API credentials directly from the request superglobal.
    // @mago-expect lint:no-request-variable
    $_REQUEST = ['signature' => yourls_auth_signature('api-service')];
    echo yourls_is_valid_user() === true ? (string) YOURLS_USER : 'denied';
    exit();
}

if ($case === 'failed refresh') {
    $token = $site['rotated'];
    $fixture->now += 60;
    $fixture->status = 503;

    // Exercise the same YOURLS handler with the fixture clock, download and storage.
    yourls_remove_filter(
        'shunt_is_valid_user',
        function_to_remove: 'UnitedWorkers\\YourlsAccess\\authenticate',
        priority: PHP_INT_MAX,
    );
    yourls_add_filter(
        'shunt_is_valid_user',
        static fn($previous) => authenticate($previous, $fixture->signingKeys()),
        PHP_INT_MAX,
        accepted_args: 1,
    );
    register_shutdown_function(static function () use ($fixture) {
        if ($fixture->downloads !== 2) {
            throw new LogicException('Expected one initial download and one refresh.');
        }
    });
}
$_SERVER['HTTP_CF_ACCESS_AUTHENTICATED_USER_EMAIL'] = 'ignored@example.org';
if ($case !== 'missing assertion') {
    $_SERVER['HTTP_CF_ACCESS_JWT_ASSERTION'] = $token;
}
if ($case === 'conflicting identity') {
    // Another login method already signed in a different user for this request.
    yourls_set_user('someone-else@example.org');
}
if (str_starts_with($case, 'bookmarklet')) {
    foreach (['kses', 'formatting', 'html'] as $part) {
        require_once YOURLS_INC . "/functions-{$part}.php";
    }
    // A cross-site link would carry these. The values exercise escaping on the confirmation page.
    $_GET = ['u' => 'https://example.com/"><script>x</script>', 'k' => 'kw"><b>'];
    if ($case === 'bookmarklet jsonp') {
        $_GET['jsonp'] = 'yourls';
    }
    if (yourls_is_valid_user() !== true) {
        echo 'denied';
        exit();
    }
    $_GET['cf_access_nonce'] = match ($case) {
        'bookmarklet confirmed' => yourls_create_nonce('cf_access_bookmarklet'),
        'bookmarklet forged nonce' => yourls_create_nonce('cf_access_bookmarklet', user: 'someone-else@example.org'),
        default => null,
    };
    ob_start();
    register_shutdown_function(static function () {
        $html = (string) ob_get_clean();
        echo match (true) {
            str_contains($html, 'yourls_callback(') && str_contains($html, 'disabled') => 'instant disabled',
            str_contains($html, '<form')
                && str_contains($html, 'name="cf_access_nonce"')
                && str_contains($html, 'value="kw&quot;&gt;&lt;b&gt;"')
                && !str_contains($html, '<script>')
                && !str_contains($html, '<b>')
                => 'confirm',
            $html === 'proceed' => 'proceed',
            default => 'unexpected: ' . $html,
        };
    });
    yourls_do_action('bookmarklet');
    echo 'proceed';
    exit();
}
if ($case === 'logout shared nonce') {
    // Core's yourls_die() renders a full page. Record only its status. Translations need core's autoloader.
    // @mago-expect lint:function-name
    function yourls__(string $text): string
    {
        return $text;
    }

    function yourls_die(string $message = '', string $title = '', int $header_code = 200): never
    {
        http_response_code($header_code);
        exit();
    }
}
$logoutDestination = null;
if ($case === 'logout' || $case === 'logout shared nonce') {
    $_GET['action'] = 'logout';
    // Core's own link uses the shared user 'logout'. The plugin requires the signed-in identity.
    $_GET['nonce'] = yourls_create_nonce('admin_logout', user: $case === 'logout' ? 'test@example.org' : 'logout');
    yourls_add_filter('redirect_location', static function (string $location, int $code) use (&$logoutDestination) {
        if ($code === 302 && yourls_did_action('logout') && yourls_did_action('pre_setcookie')) {
            $logoutDestination = $location;
        }
        return $location;
    });
}
ob_start();
register_shutdown_function(static function () use (&$logoutDestination) {
    ob_end_clean();
    $status = http_response_code();
    echo $logoutDestination ?? ($status >= 400 || !defined('YOURLS_USER') ? $status : (string) YOURLS_USER);
});
require YOURLS_INC . '/auth.php';
