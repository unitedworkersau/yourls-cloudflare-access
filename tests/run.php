<?php

declare(strict_types=1);

namespace UnitedWorkers\YourlsAccess;

use Firebase\JWT\JWT;
use InvalidArgumentException;
use RuntimeException;
use UnexpectedValueException;

if (PHP_SAPI !== 'cli') {
    exit();
}

require __DIR__ . '/../vendor/autoload.php';
require __DIR__ . '/KeyFixture.php';

// This is an assertion result, not a behavior switch.
// @mago-expect lint:no-boolean-flag-parameter
function check(bool $ok, string $name): void
{
    if (!$ok) {
        throw new RuntimeException("Failed: {$name}");
    }
    echo "PASS {$name}\n";
}

function rejects(callable $action, string $name, string $expected = UnexpectedValueException::class): void
{
    try {
        $action();
    } catch (\Throwable $throwable) {
        // The plugin maps UnexpectedValueException (a RuntimeException subclass) to 403, other failures to 503.
        if (
            !$throwable instanceof $expected
            || $expected === RuntimeException::class && $throwable instanceof UnexpectedValueException
        ) {
            throw $throwable;
        }
        check(true, $name);
        return;
    }
    throw new RuntimeException("Did not reject: {$name}");
}

/** @return array{\OpenSSLAsymmetricKey, array<string, string>} */
function keyPair(string $kid): array
{
    $private = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
    if (!$private instanceof \OpenSSLAsymmetricKey) {
        throw new RuntimeException('Unable to generate RSA test key.');
    }
    $rsa = openssl_pkey_get_details($private)['rsa'] ?? null;
    if (!is_string($rsa['n'] ?? null) || !is_string($rsa['e'] ?? null)) {
        throw new RuntimeException('Missing RSA test key parameters.');
    }
    return [
        $private,
        [
            'kty' => 'RSA',
            'kid' => $kid,
            'alg' => 'RS256',
            'use' => 'sig',
            'n' => JWT::urlsafeB64Encode($rsa['n']),
            'e' => JWT::urlsafeB64Encode($rsa['e']),
        ],
    ];
}

[$private, $jwk] = keyPair('first');
[$next, $nextJwk] = keyPair('next');
$aud = str_repeat('a', times: 64);
$team = 'example.cloudflareaccess.com';
$fixture = new KeyFixture($team, [$jwk]);
$access = $fixture->verifier($aud);
$claims = [
    'iss' => "https://{$team}",
    'aud' => [$aud],
    'type' => 'app',
    'sub' => 'test-user',
    'email' => 'test@example.org',
    'iat' => time(),
    'nbf' => time() - 1,
    'exp' => time() + 900,
];
$sign = static fn(array $data): string => JWT::encode($data, $private, 'RS256', 'first');
$token = $sign($claims);
rejects(
    fn() => new Access('example.invalid', $aud),
    name: 'untrusted key host',
    expected: InvalidArgumentException::class,
);
rejects(
    fn() => new Access('cf-cloudflare-quicktunnels.cloudflareaccess.com', $aud),
    name: 'shared Quick Tunnel issuer',
    expected: InvalidArgumentException::class,
);
rejects(fn() => new Access($team, ''), name: 'empty audience', expected: InvalidArgumentException::class);
rejects(fn() => $access->verifyAndGetEmail(''), name: 'missing token');
rejects(fn() => $access->verifyAndGetEmail('malformed'), name: 'malformed token');
rejects(fn() => $access->verifyAndGetEmail(JWT::encode(
    $claims,
    random_bytes(32),
    'HS256',
    'first',
)), name: 'non-RSA algorithm');
check($fixture->downloads === 0, name: 'invalid headers trigger no network calls');
check($access->verifyAndGetEmail($token) === $claims['email'], name: 'signed application identity');
check($access->verifyAndGetEmail($token) === $claims['email'] && $fixture->downloads === 1, name: 'reuse cached keys');
check(!str_contains(serialize($fixture->snapshot()), $claims['email']), name: 'no identity stored in cache');
rejects(fn() => $access->verifyAndGetEmail(JWT::encode($claims, $next, 'RS256', 'first')), name: 'incorrect signature');
foreach ([
    'iss' => 'https://other.cloudflareaccess.com',
    'aud' => ['other'],
    'exp' => time() - 1,
    'iat' => time() + 60,
    'nbf' => time() + 60,
    'type' => 'org',
    'sub' => '',
    'email' => '<invalid>',
] as $claim => $value) {
    rejects(fn() => $access->verifyAndGetEmail($sign([$claim => $value] + $claims)), "invalid {$claim}");
}
foreach (['iss', 'aud', 'email', 'sub', 'type', 'exp', 'iat'] as $claim) {
    $partial = $claims;
    unset($partial[$claim]);
    rejects(fn() => $access->verifyAndGetEmail($sign($partial)), "missing {$claim}");
}
$rotated = JWT::encode($claims, $next, 'RS256', 'next');
$fixture->now += 59;
$fixture->keys = [$nextJwk, $jwk];
rejects(fn() => $access->verifyAndGetEmail($rotated), name: 'unknown key at 59 seconds');
check($fixture->downloads === 1, name: 'unknown keys respect refresh interval');
$fixture->now++;
check(
    $access->verifyAndGetEmail($rotated) === $claims['email'] && $fixture->downloads === 2,
    name: 'rotate at 60 seconds',
);

$fixture->now += 3599;
$fixture->status = 503;
check(
    $access->verifyAndGetEmail($token) === $claims['email'] && $fixture->downloads === 2,
    name: 'reuse at 3599 seconds',
);
$fixture->now++;
rejects(
    fn() => $access->verifyAndGetEmail($token),
    name: 'expired at 3600 seconds and refresh unavailable',
    expected: RuntimeException::class,
);
$fixture->status = 200;
$fixture->keys = [$nextJwk];
$fixture->now += 59;
rejects(
    fn() => $access->verifyAndGetEmail($token),
    name: 'expired keys stay unusable during cooldown',
    expected: RuntimeException::class,
);
check($fixture->downloads === 3, name: 'outage suppresses repeated downloads');
$fixture->now++;
rejects(fn() => $access->verifyAndGetEmail($token), name: 'valid rotation retires the previous key');
check(
    $access->verifyAndGetEmail($rotated) === $claims['email'] && $fixture->downloads === 4,
    name: 'recover at one minute and reuse new key',
);

foreach ([
    'empty object' => [[]],
    'non-object key alongside a usable key' => [$nextJwk, false],
    'numeric key ID' => [['kid' => 42] + $jwk],
    'missing exponent alongside a usable key' => [$nextJwk, array_diff_key($jwk, ['e' => true])],
    'unsupported signing key' => [['alg' => 'RS512'] + $jwk],
    'invalid modulus' => [['n' => 'invalid!'] + $jwk],
    'unusable exponent' => [['e' => 'AQ'] + $jwk],
    'undersized modulus' => [['n' => 'Aw'] + $jwk],
    'duplicate key IDs' => [$jwk, $jwk],
] as $reason => $keys) {
    $fixture = new KeyFixture($team, [$jwk]);
    $access = $fixture->verifier($aud);
    $access->verifyAndGetEmail($token);
    // The original keys expire one second before the retry becomes due.
    $fixture->now += 3541;
    $fixture->keys = $keys;
    rejects(
        fn() => $access->verifyAndGetEmail($rotated),
        "malformed refresh fails as unavailable ({$reason})",
        RuntimeException::class,
    );
    $fixture->keys = [$nextJwk];
    rejects(
        fn() => $access->verifyAndGetEmail($rotated),
        "deny unknown key during cooldown ({$reason})",
        RuntimeException::class,
    );
    $fixture->now += 58;
    check($access->verifyAndGetEmail($token) === $claims['email'], "reuse good key during cooldown ({$reason})");
    $fixture->now++;
    rejects(
        fn() => $access->verifyAndGetEmail($token),
        "preserve original expiry ({$reason})",
        RuntimeException::class,
    );
    check($fixture->downloads === 2, "no retry before 60 seconds ({$reason})");
    $fixture->now++;
    check(
        $access->verifyAndGetEmail($rotated) === $claims['email'] && $fixture->downloads === 3,
        "retry at 60 seconds ({$reason})",
    );
}

$fixture = new KeyFixture($team, [$jwk]);
$access = $fixture->verifier($aud);
$fixture->status = 503;
rejects(fn() => $access->verifyAndGetEmail($token), name: 'first fetch unavailable', expected: RuntimeException::class);
$fixture->status = 200;
$fixture->now += 59;
rejects(fn() => $access->verifyAndGetEmail($token), name: 'cold cache cooldown', expected: RuntimeException::class);
check($fixture->downloads === 1, name: 'cold cache retries are throttled');
$fixture->now++;
check(
    $access->verifyAndGetEmail($token) === $claims['email'] && $fixture->downloads === 2,
    name: 'recover from failed first fetch',
);

$fixture = new KeyFixture($team, [$jwk]);
$access = $fixture->verifier($aud);
$fixture->writesToFail = 1;
check(
    $access->verifyAndGetEmail($token) === $claims['email'] && $fixture->downloads === 1,
    name: 'validated download works even if the cache write fails',
);
check(
    $fixture->verifier($aud)->verifyAndGetEmail($token) === $claims['email'] && $fixture->downloads === 2,
    name: 'retry a missed cache write without a cooldown',
);
check(
    $fixture->verifier($aud)->verifyAndGetEmail($token) === $claims['email'] && $fixture->downloads === 2,
    name: 'reuse persisted keys in another verifier',
);

$fixture->now += 60;
$fixture->keys = [$nextJwk];
$fixture->writesToFail = 1;
check(
    $access->verifyAndGetEmail($rotated) === $claims['email'] && $fixture->downloads === 3,
    name: 'rotation uses the validated response on an unconfirmed update',
);
check(
    $fixture->verifier($aud)->verifyAndGetEmail($rotated) === $claims['email'] && $fixture->downloads === 4,
    name: 'next request retries a missed rotation',
);
rejects(fn() => $access->verifyAndGetEmail($token), name: 'persisted rotation retires the previous key');

$fixture = new KeyFixture($team, [$jwk]);
$access = $fixture->verifier($aud);
$fixture->writesToFail = 1;
$fixture->status = 503;
rejects(
    fn() => $access->verifyAndGetEmail($token),
    name: 'failed retry timestamp write',
    expected: RuntimeException::class,
);
$fixture->status = 200;
check(
    $access->verifyAndGetEmail($token) === $claims['email'] && $fixture->downloads === 2,
    name: 'retry when no failure timestamp could be stored',
);

// Exercise the actual hook dispatcher if the plugin is installed in YOURLS.
$core = getenv('YOURLS_ROOT');
if (!$core) {
    $core = dirname(__DIR__, levels: 4);
}
if (!is_file($core . '/includes/functions-auth.php')) {
    echo "Skipping core integration tests. Set YOURLS_ROOT to a YOURLS checkout.\n";
    exit();
}
require __DIR__ . '/bootstrap.php';
$site = [
    'core' => $core,
    'team' => $team,
    'audience' => $aud,
    'jwk' => $jwk,
    'token' => $token,
    'rotated' => $rotated,
];
$yourls_user_passwords = [];
bootstrapYourls($site);
require __DIR__ . '/../plugin.php';
\yourls_do_action('plugins_loaded');
$default = \yourls_shunt_default();
$auth = static fn() => \yourls_apply_filter('shunt_is_valid_user', $default);
check($auth() === $default && !defined('YOURLS_USER'), name: 'public requests unchanged');
$isApi = static fn() => true;
\yourls_add_filter('is_API', $isApi);
define('YOURLS_ADMIN', value: true);
check($auth() === $default && !defined('YOURLS_USER'), name: 'API requests unchanged');
\yourls_remove_filter('is_API', $isApi);
$serviceSignature = \yourls_auth_signature('api-service');
$_SERVER['HTTP_CF_ACCESS_JWT_ASSERTION'] = $token;
check(\yourls_is_valid_user() === true && YOURLS_USER === $claims['email'], name: 'YOURLS login with no local users');
check(\yourls_is_valid_user() === true && \yourls_did_action('login') === 1, name: 'one login hook per request');
check(\yourls_did_action('pre_setcookie') === 0, name: 'no persistent YOURLS login cookie');
check(
    \yourls_auth_signature() === '' && \yourls_auth_signature($claims['email']) === '',
    name: 'suppress only the browser credential',
);
check(
    $serviceSignature !== '' && \yourls_auth_signature('api-service') === $serviceSignature,
    name: 'preserve explicit service account signature',
);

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
if ($html === false) {
    throw new RuntimeException('Missing Tools output buffer.');
}
check(
    !str_contains($html, 'signature=') && str_contains($html, 'service account'),
    name: 'replace both API examples with service account guidance',
);
check(
    str_starts_with($html, '<h2>Prefix-n-Shorten</h2>') && str_ends_with($html, '</main><footer>YOURLS</footer>'),
    name: 'preserve surrounding Tools content',
);
check(\yourls_is_private(), name: 'Tools page stays private');

foreach ([
    'activate' => 'activated',
    'refuse activation' => 'refused',
    'missing assertion' => '403',
    'invalid assertion' => '403',
    'unknown key' => '403',
    'key outage' => '503',
    'unconfigured' => '503',
    'public mode' => '503',
    'invalid audience setting' => '503',
    'admin' => $claims['email'],
    'stats' => $claims['email'],
    'api signature' => 'api-service',
    'api timestamp' => 'api-service',
    'same identity' => 'suppressed',
    'logout' => '/cdn-cgi/access/logout',
] as $case => $expected) {
    $process = proc_open(
        [PHP_BINARY, '-d', 'disable_functions=curl_exec', __DIR__ . '/request.php'],
        [
            ['pipe', 'r'],
            ['pipe', 'w'],
            ['pipe', 'w'],
        ],
        $pipes,
    );
    if ($process === false) {
        throw new RuntimeException("Cannot start request test: {$case}");
    }
    fwrite($pipes[0], json_encode(['site' => $site, 'case' => $case], JSON_THROW_ON_ERROR));
    fclose($pipes[0]);
    $actual = stream_get_contents($pipes[1]);
    $errors = stream_get_contents($pipes[2]);
    fclose($pipes[1]);
    fclose($pipes[2]);
    if (proc_close($process) !== 0 || $actual !== $expected) {
        throw new RuntimeException("{$case} returned [{$actual}] instead of [{$expected}]. {$errors}");
    }
    check(true, "YOURLS request: {$case}");
}
