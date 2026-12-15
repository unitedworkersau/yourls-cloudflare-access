<?php

declare(strict_types=1);

// Each case runs in its own process because YOURLS stores the current user
// in a constant and the authentication handler terminates failed requests.
if (PHP_SAPI !== 'cli') {
    exit;
}

[$core, $case, $token, $cache] = json_decode(stream_get_contents(STDIN), true, 16, JSON_THROW_ON_ERROR);
define('YOURLS_ABSPATH', $core);
define('YOURLS_INC', $core . '/includes');
define('YOURLS_PRIVATE', true);
define('YOURLS_SITE', 'https://example.org');
define('YOURLS_COOKIEKEY', bin2hex(random_bytes(32)));
define('YOURLS_CF_ACCESS_TEAM_DOMAIN', 'example.cloudflareaccess.com');
if ($case !== 'unconfigured') {
    define('YOURLS_CF_ACCESS_AUD', str_repeat('a', 64));
}
define($case === 'stats' ? 'YOURLS_INFOS' : 'YOURLS_ADMIN', true);
$_SERVER['SERVER_PROTOCOL'] = 'HTTP/1.1';
$_SERVER['HTTPS'] = 'on';
$yourls_user_passwords = [];
require YOURLS_INC . '/functions-plugins.php';
require YOURLS_INC . '/functions.php';
require YOURLS_INC . '/functions-links.php';
require YOURLS_INC . '/functions-auth.php';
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
$_SERVER['HTTP_CF_ACCESS_AUTHENTICATED_USER_EMAIL'] = 'ignored@example.org';
if ($case !== 'missing assertion') {
    $_SERVER['HTTP_CF_ACCESS_JWT_ASSERTION'] = $case === 'invalid assertion' ? 'invalid' : $token;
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
