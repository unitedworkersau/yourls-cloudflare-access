<?php

declare(strict_types=1);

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
/** @var array{site: array{core: string, team: string, audience: string, jwk: array<string, string>, token: string, rotated: string}, case: string} $request */
$request = json_decode($input, associative: true, depth: 16, flags: JSON_THROW_ON_ERROR);
['site' => $site, 'case' => $case] = $request;
$yourls_user_passwords = [];
bootstrapYourls($site, $case);
$token = in_array($case, ['unknown key', 'key outage'], strict: true) ? $site['rotated'] : $site['token'];
define(match ($case) {
    'stats' => 'YOURLS_INFOS',
    'api signature', 'api timestamp' => 'YOURLS_API',
    default => 'YOURLS_ADMIN',
}, value: true);

function yourls_debug_log(string $message): string
{
    return $message;
}

if ($case === 'activate' || $case === 'refuse activation') {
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
$_SERVER['HTTP_CF_ACCESS_AUTHENTICATED_USER_EMAIL'] = 'ignored@example.org';
if ($case !== 'missing assertion') {
    $_SERVER['HTTP_CF_ACCESS_JWT_ASSERTION'] = $case === 'invalid assertion' ? 'invalid' : $token;
}
if ($case === 'same identity') {
    yourls_set_user('test@example.org');
    echo yourls_is_valid_user() === true && yourls_auth_signature() === '' ? 'suppressed' : 'failed';
    exit();
}
$logoutDestination = null;
if ($case === 'logout') {
    $_GET['action'] = 'logout';
    $_GET['nonce'] = yourls_create_nonce('admin_logout', user: 'logout');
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
