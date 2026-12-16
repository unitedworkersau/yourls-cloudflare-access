<?php

declare(strict_types=1);

use UnitedWorkers\YourlsAccess\VerificationUnavailable;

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
$yourls_user_passwords = [];
$fixture = bootstrapYourls($site, $case);
$token = $case === 'unknown key' ? $site['rotated'] : $site['token'];

// Tools defines YOURLS_ADMIN itself when rendering the installed page.
if ($case !== 'tools') {
    define(match ($case) {
        'stats' => 'YOURLS_INFOS',
        'api signature', 'api timestamp' => 'YOURLS_API',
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
    echo $result === true ? 'activated' : 'refused';
    exit();
}

require __DIR__ . '/../plugin.php';
yourls_do_action('plugins_loaded');
if ($case === 'tools') {
    define('YOURLS_CONFIGFILE', __DIR__ . '/tools/config.php');
    $_SERVER['HTTP_USER_AGENT'] = 'YOURLS test';
    $_SERVER['HTTP_CF_ACCESS_JWT_ASSERTION'] = $token;
    $serviceSignature = yourls_auth_signature('api-service');
    require __DIR__ . '/tools/variants.php';
    require $site['core'] . '/admin/tools.php';
    if (!yourls_is_private() || yourls_auth_signature() !== '') {
        throw new LogicException('Tools must stay private and suppress the browser signature.');
    }
    if ($serviceSignature === '' || yourls_auth_signature('api-service') !== $serviceSignature) {
        throw new LogicException('Tools changed the service account signature.');
    }
    exit();
}

if (yourls_is_API()) {
    $yourls_user_passwords = ['api-service' => 'fixture'];
    $signature = yourls_auth_signature('api-service');
    $params = [];
    if ($case === 'api timestamp') {
        $params['timestamp'] = time();
        $signature = hash('sha256', $params['timestamp'] . $signature);
    }
    // YOURLS reads API credentials directly from the request superglobal.
    // @mago-expect lint:no-request-variable
    $_REQUEST = ['signature' => $signature] + $params;
    echo yourls_is_valid_user() === true ? (string) YOURLS_USER : 'denied';
    exit();
}

$refresh = match ($case) {
    'unknown key after refresh' => ['status' => 200, 'keys' => [$site['jwk']]],
    'failed refresh' => ['status' => 503, 'keys' => [$site['jwk']]],
    'malformed refresh' => ['status' => 200, 'keys' => []],
    'refresh cooldown' => ['status' => 503, 'keys' => [$site['jwk']], 'primeFailure' => true],
    default => null,
};
if ($refresh !== null) {
    $token = $site['rotated'];
    $fixture->now += 60;
    $fixture->status = $refresh['status'];
    $fixture->keys = $refresh['keys'];
    if ($refresh['primeFailure'] ?? false) {
        if (!$fixture->verifier($site['audience'])->verify($token) instanceof VerificationUnavailable) {
            throw new LogicException('Expected refresh to fail.');
        }
        $fixture->status = 200;
    }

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
    $_SERVER['HTTP_CF_ACCESS_JWT_ASSERTION'] = $case === 'invalid assertion' ? 'invalid' : $token;
}
$invalidPayload = match ($case) {
    'malformed payload' => '{',
    'null payload' => ' null ',
    default => null,
};
if ($invalidPayload !== null) {
    [$header, , $signature] = explode('.', $token);
    $payload = Firebase\JWT\JWT::urlsafeB64Encode($invalidPayload);
    $_SERVER['HTTP_CF_ACCESS_JWT_ASSERTION'] = "{$header}.{$payload}.{$signature}";
}
if ($case === 'same identity') {
    yourls_set_user('test@example.org');
    echo yourls_is_valid_user() === true && yourls_auth_signature() === '' ? 'suppressed' : 'failed';
    exit();
}
if (str_starts_with($case, 'bookmarklet')) {
    require_once YOURLS_INC . '/functions-kses.php';
    require_once YOURLS_INC . '/functions-formatting.php';
    require_once YOURLS_INC . '/functions-html.php';
    // A cross-site link would carry these. The values exercise escaping on the confirmation page.
    $_GET = ['u' => 'https://example.com/"><script>x</script>', 'k' => 'kw"><b>'];
    if ($case === 'bookmarklet jsonp') {
        $_GET['jsonp'] = 'yourls';
    }
    if (yourls_is_valid_user() !== true) {
        echo 'denied';
        exit();
    }
    if ($case === 'bookmarklet confirmed') {
        $_GET['cf_access_nonce'] = yourls_create_nonce('cf_access_bookmarklet');
    }
    if ($case === 'bookmarklet forged nonce') {
        $_GET['cf_access_nonce'] = yourls_create_nonce('cf_access_bookmarklet', user: 'someone-else@example.org');
    }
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
            $html === 'proceed' => yourls_restrict_remote_title_fetch() ? 'proceed' : 'title fetch unrestricted',
            default => 'unexpected: ' . $html,
        };
    });
    yourls_do_action('bookmarklet');
    echo 'proceed';
    exit();
}
if ($case === 'logout shared nonce') {
    // functions-html.php and the translation functions are not loaded here.
    // @mago-expect lint:function-name
    function yourls__(string $text, string $domain = 'default'): string
    {
        return $text;
    }

    // Record the status that core would send.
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
    echo $logoutDestination ?? (defined('YOURLS_USER') ? (string) YOURLS_USER : http_response_code());
});
require YOURLS_INC . '/auth.php';
