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
        // The plugin maps UnexpectedValueException (a RuntimeException subclass) to 403, other failures to 503.
        if (!$e instanceof $expected || ($expected === RuntimeException::class && $e instanceof UnexpectedValueException)) {
            throw $e;
        }
        check(true, $name);
        return;
    }
    throw new RuntimeException("Did not reject: $name");
}

// Control the plugin clock without sleeping or altering the JWT library's clock.
function time(): int
{
    return $GLOBALS['now'];
}

// Sign and verify with temporary RSA keys. Simulate the network and YOURLS storage.
function curl_exec($curl): string
{
    global $downloads, $response, $team;
    ++$downloads;
    if (\curl_getinfo($curl, CURLINFO_EFFECTIVE_URL) !== "https://$team/cdn-cgi/access/certs") {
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

$now = \time();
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
    'email' => 'test@example.org', 'iat' => time(), 'nbf' => time() - 1, 'exp' => time() + 900,
];
$sign = static fn (array $data): string => JWT::encode($data, $private, 'RS256', 'first');
$token = $sign($claims);
rejects(fn () => new Access('example.invalid', $aud), 'untrusted key host', InvalidArgumentException::class);
rejects(fn () => new Access('cf-cloudflare-quicktunnels.cloudflareaccess.com', $aud), 'shared Quick Tunnel issuer', InvalidArgumentException::class);
rejects(fn () => new Access($team, ''), 'empty audience', InvalidArgumentException::class);
rejects(fn () => $access->verifyAndGetEmail(''), 'missing token');
rejects(fn () => $access->verifyAndGetEmail('malformed'), 'malformed token');
rejects(fn () => $access->verifyAndGetEmail(JWT::encode($claims, random_bytes(32), 'HS256', 'first')), 'non-RSA algorithm');
check($downloads === 0, 'invalid headers trigger no network calls');
check($access->verifyAndGetEmail($token) === $claims['email'], 'signed application identity');
check($access->verifyAndGetEmail($token) === $claims['email'] && $downloads === 1, 'reuse cached keys');
check(!str_contains(serialize($options), $claims['email']), 'no identity stored in cache');
rejects(fn () => $access->verifyAndGetEmail(JWT::encode($claims, $next, 'RS256', 'first')), 'incorrect signature');
foreach ([
    'iss' => 'https://other.cloudflareaccess.com', 'aud' => ['other'], 'exp' => time() - 1,
    'iat' => time() + 60, 'nbf' => time() + 60, 'type' => 'org', 'sub' => '', 'email' => '<invalid>',
] as $claim => $value) {
    rejects(fn () => $access->verifyAndGetEmail($sign([$claim => $value] + $claims)), "invalid $claim");
}
foreach (['iss', 'aud', 'email', 'sub', 'type', 'exp', 'iat'] as $claim) {
    $partial = $claims;
    unset($partial[$claim]);
    rejects(fn () => $access->verifyAndGetEmail($sign($partial)), "missing $claim");
}
$rotated = JWT::encode($claims, $next, 'RS256', 'next');
rejects(fn () => $access->verifyAndGetEmail($rotated), 'unknown key');
check($downloads === 1, 'unknown keys respect refresh interval');
$option = 'uwu_cloudflare_access_jwks';
$original = $options[$option];
foreach ([
    'empty object' => [[]],
    'missing exponent alongside a usable key' => [$nextJwk, array_diff_key($jwk, ['e' => true])],
    'unsupported signing key' => [['alg' => 'RS512'] + $jwk],
    'invalid modulus' => [['n' => 'invalid!'] + $jwk],
    'unusable exponent' => [['e' => 'AQ'] + $jwk],
    'undersized modulus' => [['n' => 'Aw'] + $jwk],
    'duplicate key IDs' => [$jwk, $jwk],
] as $reason => $keys) {
    $now += 61;
    $response = ['keys' => $keys];
    $before = $downloads;
    rejects(fn () => $access->verifyAndGetEmail($rotated), "malformed refresh fails as unavailable ($reason)", RuntimeException::class);
    check($options[$option] === $original, "preserve original keys and expiry ($reason)");
    rejects(fn () => $access->verifyAndGetEmail($rotated), "deny unknown key during cooldown ($reason)", RuntimeException::class);
    check($access->verifyAndGetEmail($token) === $claims['email'] && $downloads === $before + 1, "reuse good key during cooldown ($reason)");
}
$now += 61;
$before = $downloads;
$response = ['keys' => [$nextJwk, $jwk]];
check($access->verifyAndGetEmail($rotated) === $claims['email'] && $downloads === $before + 1, 'key rotation after retry interval');
$options[$option]['fetched'] -= 3601;
$status = 503;
$before = $downloads;
rejects(fn () => $access->verifyAndGetEmail($token), 'expired cache and failed refresh', RuntimeException::class);
$status = 200;
$response = ['keys' => [$nextJwk]];
$now += 59;
rejects(fn () => $access->verifyAndGetEmail($token), 'expired keys stay unusable during cooldown', RuntimeException::class);
check($downloads === $before + 1, 'outage suppresses repeated downloads');
$now += 1;
rejects(fn () => $access->verifyAndGetEmail($token), 'valid rotation retires the previous key');
check($access->verifyAndGetEmail($rotated) === $claims['email'] && $downloads === $before + 2, 'recover at one minute and reuse new key');

// A failed first fetch has no existing key cache to carry the retry interval.
$options = [];
$status = 503;
$before = $downloads;
rejects(fn () => $access->verifyAndGetEmail($token), 'first fetch unavailable', RuntimeException::class);
rejects(fn () => $access->verifyAndGetEmail($token), 'cold cache cooldown', RuntimeException::class);
check($downloads === $before + 1, 'cold cache retries are throttled');
$status = 200;
$response = ['keys' => [$jwk]];
$now += 60;
check($access->verifyAndGetEmail($token) === $claims['email'], 'recover from failed first fetch');

// Exercise the actual hook dispatcher if the plugin is installed in YOURLS.
$core = getenv('YOURLS_ROOT') ?: dirname(__DIR__, 4);
if (!is_file($core . '/includes/functions-auth.php')) {
    echo "Skipping core integration tests. Set YOURLS_ROOT to a YOURLS checkout.\n";
    exit;
}
require __DIR__ . '/bootstrap.php';
bootstrapYourls($core, $team, $aud);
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
$serviceSignature = \yourls_auth_signature('api-service');
$_SERVER['HTTP_CF_ACCESS_JWT_ASSERTION'] = $token;
check(\yourls_is_valid_user() === true && YOURLS_USER === $claims['email'], 'YOURLS login with no local users');
check(\yourls_is_valid_user() === true && \yourls_did_action('login') === 1, 'one login hook per request');
check(\yourls_did_action('pre_setcookie') === 0, 'no persistent YOURLS login cookie');
check(\yourls_auth_signature() === '' && \yourls_auth_signature($claims['email']) === '', 'suppress only the browser credential');
check($serviceSignature !== '' && \yourls_auth_signature('api-service') === $serviceSignature, 'preserve explicit service account signature');

// Exercise the Tools hook with the two API examples emitted by YOURLS 1.10.6.
ob_start();
$level = ob_get_level();
\yourls_do_action('social_bookmarklet_buttons_after');
echo '<h2>Prefix-n-Shorten</h2><h2>Secure passwordless API call</h2>';
echo '<p>/yourls-api.php?signature=' . \yourls_auth_signature() . '&action=...</p>';
echo '<p>/yourls-api.php?timestamp=123&signature=' . hash('sha256', '123' . \yourls_auth_signature()) . '</p>';
echo '</main><footer>YOURLS</footer>';
while (ob_get_level() > $level) {
    ob_end_flush();
}
$html = ob_get_clean();
check(!str_contains($html, 'signature=') && str_contains($html, 'service account'), 'replace both API examples with service account guidance');
check(str_starts_with($html, '<h2>Prefix-n-Shorten</h2>') && str_ends_with($html, '</main><footer>YOURLS</footer>'), 'preserve surrounding Tools content');
check(\yourls_is_private(), 'Tools page stays private');

foreach ([
    'activate' => 'activated',
    'refuse activation' => 'refused',
    'missing assertion' => '403',
    'invalid assertion' => '403',
    'unconfigured' => '503',
    'admin' => $claims['email'],
    'stats' => $claims['email'],
    'api signature' => 'api-service',
    'api timestamp' => 'api-service',
    'same identity' => 'suppressed',
    'logout' => '/cdn-cgi/access/logout',
] as $case => $expected) {
    $process = proc_open([PHP_BINARY, __DIR__ . '/request.php'], [
        ['pipe', 'r'], ['pipe', 'w'], ['pipe', 'w'],
    ], $pipes);
    $cache = ['issuer' => $claims['iss'], 'fetched' => \time(), 'keys' => [$jwk]];
    fwrite($pipes[0], json_encode([$core, $case, $token, $cache, $team, $aud], JSON_THROW_ON_ERROR));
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
