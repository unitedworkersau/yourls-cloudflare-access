<?php

declare(strict_types=1);

// Each case runs in its own process because YOURLS stores the current user
// in a constant and the authentication handler terminates failed requests.
if (PHP_SAPI !== 'cli') {
    exit;
}

require __DIR__ . '/bootstrap.php';
[$core, $case, $token, $cache, $team, $aud] = json_decode(stream_get_contents(STDIN), true, 16, JSON_THROW_ON_ERROR);
bootstrapYourls($core, $team, $case === 'unconfigured' ? null : $aud);
define(match ($case) {
    'stats' => 'YOURLS_INFOS',
    'api signature', 'api timestamp' => 'YOURLS_API',
    default => 'YOURLS_ADMIN',
}, true);

function yourls_debug_log(string $message): string { return $message; }

function yourls_get_option($name): mixed
{
    return $name === 'uwu_cloudflare_access_jwks' ? $GLOBALS['cache'] : false;
}

if ($case === 'activate' || $case === 'refuse activation') {
    yourls_do_action('plugins_loaded');
    if ($case === 'activate') {
        $_SERVER['HTTP_CF_ACCESS_JWT_ASSERTION'] = $token;
    }
    $result = yourls_include_file_sandbox(dirname(__DIR__) . '/plugin.php');
    echo $result === true ? 'activated' : 'refused';
    exit;
}

require dirname(__DIR__) . '/plugin.php';
yourls_do_action('plugins_loaded');
if (yourls_is_API()) {
    $yourls_user_passwords = ['api-service' => 'fixture'];
    $_REQUEST['signature'] = yourls_auth_signature('api-service');
    if ($case === 'api timestamp') {
        $_REQUEST['timestamp'] = time();
        $_REQUEST['signature'] = hash('sha256', $_REQUEST['timestamp'] . $_REQUEST['signature']);
    }
    echo yourls_is_valid_user() === true ? YOURLS_USER : 'denied';
    exit;
}
$_SERVER['HTTP_CF_ACCESS_AUTHENTICATED_USER_EMAIL'] = 'ignored@example.org';
if ($case !== 'missing assertion') {
    $_SERVER['HTTP_CF_ACCESS_JWT_ASSERTION'] = $case === 'invalid assertion' ? 'invalid' : $token;
}
if ($case === 'same identity') {
    yourls_set_user('test@example.org');
    echo yourls_is_valid_user() === true && yourls_auth_signature() === '' ? 'suppressed' : 'failed';
    exit;
}
if ($case === 'logout') {
    $_GET['action'] = 'logout';
    $_REQUEST['nonce'] = yourls_create_nonce('admin_logout', 'logout');
    yourls_add_filter('redirect_location', static function ($location, $code) {
        if ($code === 302 && yourls_did_action('logout') && yourls_did_action('pre_setcookie')) {
            $GLOBALS['logoutDestination'] = $location;
        }
        return $location;
    });
}
ob_start();
register_shutdown_function(static function () {
    ob_end_clean();
    echo $GLOBALS['logoutDestination'] ?? (defined('YOURLS_USER') ? YOURLS_USER : http_response_code());
});
require YOURLS_INC . '/auth.php';
