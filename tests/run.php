<?php

declare(strict_types=1);

namespace UnitedWorkers\YourlsAccess;

use Firebase\JWT\JWT;
use InvalidArgumentException;
use RuntimeException;
use UnexpectedValueException;

if (PHP_SAPI !== 'cli') {
    exit;
}

require dirname(__DIR__) . '/vendor/autoload.php';

function check(bool $ok, string $name): void
{
    if (!$ok) {
        throw new RuntimeException("Failed: $name");
    }
    echo "PASS $name\n";
}

function rejects(callable $action, string $name, string $expected = UnexpectedValueException::class): void
{
    try {
        $action();
    } catch (\Throwable $e) {
        if (!$e instanceof $expected) {
            throw $e;
        }
        check(true, $name);
        return;
    }
    throw new RuntimeException("Did not reject: $name");
}

// Only the network boundary and YOURLS storage are simulated. All signatures
// are made and verified using temporary RSA keys generated for this process.
function curl_exec($curl): string
{
    global $downloads, $response;
    ++$downloads;
    if (\curl_getinfo($curl, CURLINFO_EFFECTIVE_URL) !== 'https://example.cloudflareaccess.com/cdn-cgi/access/certs') {
        throw new \LogicException('Unexpected key source');
    }
    return json_encode($response, JSON_THROW_ON_ERROR);
}

function curl_getinfo($curl, $field): int
{
    return $GLOBALS['status'];
}

function yourls_get_option($name): mixed
{
    return $GLOBALS['options'][$name] ?? false;
}

function yourls_update_option($name, $value): bool
{
    $GLOBALS['options'][$name] = $value;
    return true;
}

function fixture(string $kid): array
{
    $private = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
    $rsa = openssl_pkey_get_details($private)['rsa'];
    return [$private, [
        'kty' => 'RSA', 'kid' => $kid, 'alg' => 'RS256', 'use' => 'sig',
        'n' => JWT::urlsafeB64Encode($rsa['n']), 'e' => JWT::urlsafeB64Encode($rsa['e']),
    ]];
}

$downloads = 0;
$status = 200;
[$private, $jwk] = fixture('first');
[$next, $nextJwk] = fixture('next');
$response = ['keys' => [$jwk]];
$aud = str_repeat('a', 64);
$team = 'example.cloudflareaccess.com';
$access = new Access($team, $aud);
$claims = [
    'iss' => "https://$team", 'aud' => [$aud], 'type' => 'app', 'sub' => 'test-user',
    'email' => 'test@example.org', 'iat' => time(), 'nbf' => time() - 1, 'exp' => time() + 300,
];
$sign = static fn (array $data): string => JWT::encode($data, $private, 'RS256', 'first');
$token = $sign($claims);
rejects(fn () => new Access('example.invalid', $aud), 'untrusted key host', InvalidArgumentException::class);
rejects(fn () => new Access('cf-cloudflare-quicktunnels.cloudflareaccess.com', $aud), 'shared Quick Tunnel issuer', InvalidArgumentException::class);
rejects(fn () => new Access($team, ''), 'empty audience', InvalidArgumentException::class);
rejects(fn () => $access->email(''), 'missing token');
rejects(fn () => $access->email('malformed'), 'malformed token');
rejects(fn () => $access->email(JWT::encode($claims, random_bytes(32), 'HS256', 'first')), 'non-RSA algorithm');
check($downloads === 0, 'invalid headers trigger no network calls');
check($access->email($token) === $claims['email'], 'signed application identity');
check($access->email($token) === $claims['email'] && $downloads === 1, 'reuse cached keys');
check(!str_contains(serialize($options), $claims['email']), 'no identity stored in cache');
rejects(fn () => $access->email(JWT::encode($claims, $next, 'RS256', 'first')), 'incorrect signature');
foreach ([
    'iss' => 'https://other.cloudflareaccess.com', 'aud' => ['other'], 'exp' => time() - 1,
    'iat' => time() + 60, 'nbf' => time() + 60, 'type' => 'org', 'sub' => '', 'email' => '<invalid>',
] as $claim => $value) {
    rejects(fn () => $access->email($sign([$claim => $value] + $claims)), "invalid $claim");
}
foreach (['iss', 'aud', 'email', 'sub', 'type', 'exp', 'iat'] as $claim) {
    $partial = $claims;
    unset($partial[$claim]);
    rejects(fn () => $access->email($sign($partial)), "missing $claim");
}
$rotated = JWT::encode($claims, $next, 'RS256', 'next');
rejects(fn () => $access->email($rotated), 'unknown key');
check($downloads === 1, 'unknown keys respect refresh interval');
$options['uwu_cloudflare_access_jwks']['fetched'] -= 61;
$response = ['keys' => [$nextJwk, $jwk]];
check($access->email($rotated) === $claims['email'] && $downloads === 2, 'key rotation');
$options['uwu_cloudflare_access_jwks']['fetched'] -= 3601;
$status = 503;
rejects(fn () => $access->email($token), 'expired cache and failed refresh', RuntimeException::class);
$status = 200;

// Exercise the actual hook dispatcher if the plugin is installed in YOURLS.
$core = getenv('YOURLS_ROOT') ?: dirname(__DIR__, 4);
if (!is_file($core . '/includes/functions-auth.php')) {
    echo "Skipping core integration tests. Set YOURLS_ROOT to a YOURLS checkout.\n";
    exit;
}
define('YOURLS_ABSPATH', $core);
define('YOURLS_INC', $core . '/includes');
define('YOURLS_PRIVATE', true);
define('YOURLS_CF_ACCESS_TEAM_DOMAIN', $team);
define('YOURLS_CF_ACCESS_AUD', $aud);
define('YOURLS_COOKIEKEY', bin2hex(random_bytes(32)));
$yourls_user_passwords = [];
require YOURLS_INC . '/functions-plugins.php';
require YOURLS_INC . '/functions.php';
require YOURLS_INC . '/functions-auth.php';
require dirname(__DIR__) . '/plugin.php';
\yourls_do_action('plugins_loaded');
$default = \yourls_shunt_default();
$auth = static fn () => \yourls_apply_filter('shunt_is_valid_user', $default);
check($auth() === $default && !defined('YOURLS_USER'), 'public requests unchanged');
$isApi = static fn () => true;
\yourls_add_filter('is_API', $isApi);
define('YOURLS_ADMIN', true);
check($auth() === $default && !defined('YOURLS_USER'), 'API requests unchanged');
\yourls_remove_filter('is_API', $isApi);
$_SERVER['HTTP_CF_ACCESS_JWT_ASSERTION'] = $token;
check(\yourls_is_valid_user() === true && YOURLS_USER === $claims['email'], 'YOURLS login with no local users');
check(\yourls_is_valid_user() === true && \yourls_did_action('login') === 1, 'one login hook per request');
check(\yourls_did_action('pre_setcookie') === 0, 'no persistent YOURLS login cookie');
check(\yourls_auth_signature() === '', 'no API credential on the Tools page');

foreach ([
    'activate' => 'activated',
    'refuse activation' => 'refused',
    'missing assertion' => '403',
    'invalid assertion' => '403',
    'unconfigured' => '503',
    'admin' => $claims['email'],
    'stats' => $claims['email'],
    'logout' => '/cdn-cgi/access/logout',
] as $case => $expected) {
    $process = proc_open([PHP_BINARY, __DIR__ . '/request.php'], [
        ['pipe', 'r'], ['pipe', 'w'], ['pipe', 'w'],
    ], $pipes);
    $cache = ['issuer' => $claims['iss'], 'fetched' => time(), 'keys' => [$jwk]];
    fwrite($pipes[0], json_encode([$core, $case, $token, $cache], JSON_THROW_ON_ERROR));
    fclose($pipes[0]);
    $actual = stream_get_contents($pipes[1]);
    $errors = stream_get_contents($pipes[2]);
    fclose($pipes[1]);
    fclose($pipes[2]);
    if (proc_close($process) !== 0 || $actual !== $expected) {
        throw new RuntimeException("$case returned [$actual] instead of [$expected]. $errors");
    }
    check(true, "YOURLS request: $case");
}
