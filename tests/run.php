<?php

declare(strict_types=1);

namespace UnitedWorkers\YourlsAccess;

use Firebase\JWT\JWT;
use InvalidArgumentException;
use RuntimeException;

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
foreach ([
    'untrusted key host' => ['example.invalid', $aud],
    'shared Quick Tunnel issuer' => ['cf-cloudflare-quicktunnels.cloudflareaccess.com', $aud],
    'empty audience' => [$team, ''],
] as $reason => [$domain, $audience]) {
    try {
        new Access($domain, $audience);
        throw new RuntimeException("Accepted {$reason}");
    } catch (InvalidArgumentException) {
        check(true, $reason);
    }
}
check($access->verify('') instanceof SignInDenied, name: 'missing token');
check($access->verify('malformed') instanceof SignInDenied, name: 'malformed token');
check(
    $access->verify(JWT::encode($claims, random_bytes(32), 'HS256', 'first')) instanceof SignInDenied,
    name: 'non-RSA algorithm',
);
check($fixture->downloads === 0, name: 'invalid headers trigger no network calls');
check($access->verify($token) === $claims['email'], name: 'signed application identity');
check($access->verify($token) === $claims['email'] && $fixture->downloads === 1, name: 'reuse cached keys');
check(!str_contains(serialize($fixture->snapshot()), $claims['email']), name: 'no identity stored in cache');
check(
    $access->verify(JWT::encode($claims, $next, 'RS256', 'first')) instanceof SignInDenied,
    name: 'incorrect signature',
);
foreach ([
    'iss' => 'https://other.cloudflareaccess.com',
    'aud' => ['other'],
    'exp' => time() - 1,
    'iat' => time() + AccessClaims::CLOCK_SKEW + 5,
    'nbf' => time() + AccessClaims::CLOCK_SKEW + 5,
    'type' => 'org',
    'sub' => '',
    'email' => '<invalid>',
] as $claim => $value) {
    check($access->verify($sign([$claim => $value] + $claims)) instanceof SignInDenied, "invalid {$claim}");
}
foreach (['iat', 'nbf'] as $claim) {
    check($access->verify($sign([$claim => time() + 5]
    + $claims)) === $claims['email'], "tolerate a fast {$claim} clock");
}
check(JWT::$leeway === 0, name: 'restore the shared JWT leeway');
foreach (['iss', 'aud', 'email', 'sub', 'type', 'exp', 'iat'] as $claim) {
    $partial = $claims;
    unset($partial[$claim]);
    check($access->verify($sign($partial)) instanceof SignInDenied, "missing {$claim}");
}
$rotated = JWT::encode($claims, $next, 'RS256', 'next');
$fixture->now += 59;
$fixture->keys = [$nextJwk, $jwk];
check($access->verify($rotated) instanceof SignInDenied, name: 'unknown key at 59 seconds');
check($fixture->downloads === 1, name: 'unknown keys respect refresh interval');
$fixture->now++;
check($access->verify($rotated) === $claims['email'] && $fixture->downloads === 2, name: 'rotate at 60 seconds');

$fixture->now += 3599;
$fixture->status = 503;
check($access->verify($token) === $claims['email'] && $fixture->downloads === 2, name: 'reuse at 3599 seconds');
$fixture->now++;
check(
    $access->verify($token) instanceof VerificationUnavailable,
    name: 'expired at 3600 seconds and refresh unavailable',
);
$fixture->status = 200;
$fixture->keys = [$nextJwk];
$fixture->now += 59;
check($access->verify($token) instanceof VerificationUnavailable, name: 'expired keys stay unusable during cooldown');
check($fixture->downloads === 3, name: 'outage suppresses repeated downloads');
$fixture->now++;
check($access->verify($token) instanceof SignInDenied, name: 'valid rotation retires the previous key');
check(
    $access->verify($rotated) === $claims['email'] && $fixture->downloads === 4,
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
    check($access->verify($token) === $claims['email'], "prime keys before malformed refresh ({$reason})");
    // The original keys expire one second before the retry becomes due.
    $fixture->now += 3541;
    $fixture->keys = $keys;
    check(
        $access->verify($rotated) instanceof VerificationUnavailable,
        "malformed refresh fails as unavailable ({$reason})",
    );
    $fixture->keys = [$nextJwk];
    check($access->verify($rotated) instanceof VerificationUnavailable, "deny unknown key during cooldown ({$reason})");
    $fixture->now += 58;
    check($access->verify($token) === $claims['email'], "reuse good key during cooldown ({$reason})");
    $fixture->now++;
    check($access->verify($token) instanceof VerificationUnavailable, "preserve original expiry ({$reason})");
    check($fixture->downloads === 2, "no retry before 60 seconds ({$reason})");
    $fixture->now++;
    check(
        $access->verify($rotated) === $claims['email'] && $fixture->downloads === 3,
        "retry at 60 seconds ({$reason})",
    );
}

$fixture = new KeyFixture($team, [$jwk]);
$access = $fixture->verifier($aud);
$fixture->status = 503;
check($access->verify($token) instanceof VerificationUnavailable, name: 'first fetch unavailable');
$fixture->status = 200;
$fixture->now += 59;
check($access->verify($token) instanceof VerificationUnavailable, name: 'cold cache cooldown');
check($fixture->downloads === 1, name: 'cold cache retries are throttled');
$fixture->now++;
check(
    $access->verify($token) === $claims['email'] && $fixture->downloads === 2,
    name: 'recover from failed first fetch',
);

$fixture = new KeyFixture($team, [$jwk]);
$access = $fixture->verifier($aud);
$fixture->writesToFail = 1;
check(
    $access->verify($token) === $claims['email'] && $fixture->downloads === 1,
    name: 'validated download works even if the cache write fails',
);
check(
    $fixture->verifier($aud)->verify($token) === $claims['email'] && $fixture->downloads === 2,
    name: 'retry a missed cache write without a cooldown',
);
check(
    $fixture->verifier($aud)->verify($token) === $claims['email'] && $fixture->downloads === 2,
    name: 'reuse persisted keys in another verifier',
);

$fixture->now += 60;
$fixture->keys = [$nextJwk];
$fixture->writesToFail = 1;
check(
    $access->verify($rotated) === $claims['email'] && $fixture->downloads === 3,
    name: 'rotation uses the validated response on an unconfirmed update',
);
check(
    $fixture->verifier($aud)->verify($rotated) === $claims['email'] && $fixture->downloads === 4,
    name: 'next request retries a missed rotation',
);
check($access->verify($token) instanceof SignInDenied, name: 'persisted rotation retires the previous key');

$fixture = new KeyFixture($team, [$jwk]);
$access = $fixture->verifier($aud);
$fixture->writesToFail = 1;
$fixture->status = 503;
check($access->verify($token) instanceof VerificationUnavailable, name: 'failed retry timestamp write');
$fixture->status = 200;
check(
    $access->verify($token) === $claims['email'] && $fixture->downloads === 2,
    name: 'retry when no failure timestamp could be stored',
);

$fixture = new KeyFixture($team, [$jwk]);
$fixture->whileLocked = static function () use ($fixture, $aud, $token): void {
    $fixture->verifier($aud)->verify($token);
};
check(
    $fixture->verifier($aud)->verify($token) === $claims['email'] && $fixture->downloads === 1,
    name: 'reuse keys another request refreshed while this one waited',
);
check($fixture->locks === 2, name: 'refresh keys under the lock');
check(
    $fixture->verifier($aud)->verify($token) === $claims['email'] && $fixture->locks === 2,
    name: 'cached keys need no lock',
);

$fixture = new KeyFixture($team, [$jwk]);
$fixture->writesToThrow = 1;
check(
    $fixture->verifier($aud)->verify($token) === $claims['email'],
    name: 'a storage error does not discard a validated download',
);
$fixture = new KeyFixture($team, [$jwk]);
$fixture->status = 503;
$fixture->writesToThrow = 1;
$failed = $fixture->verifier($aud)->verify($token);
check(
    $failed instanceof VerificationUnavailable && str_contains($failed->cause, 'HTTP 503'),
    name: 'a storage error keeps the download failure cause',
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
$coreLogout =
    'Hello (<a href="https://example.org/admin/index.php?action=logout&nonce='
    . \yourls_create_nonce('admin_logout', user: 'logout')
    . '">Logout</a>)';
$boundLogout = \yourls_apply_filter('logout_link', $coreLogout);
if (!is_string($boundLogout)) {
    throw new RuntimeException('The logout link filter must return a string.');
}
check(
    str_contains($boundLogout, 'nonce=' . \yourls_create_nonce('admin_logout', user: $claims['email']))
    && !str_contains($boundLogout, 'nonce=' . \yourls_create_nonce('admin_logout', user: 'logout')),
    name: 'bind the logout link to the signed-in identity',
);
check(\yourls_restrict_remote_title_fetch(), name: 'keep the title fetch SSRF check for signed-in users');

/** @return array{string, string} */
function runRequest(array $site, string $case, array $tools = []): array
{
    $pipes = [];
    $process = proc_open(
        [PHP_BINARY, '-d', 'disable_functions=curl_exec', '-d', 'error_log=php://stderr', __DIR__ . '/request.php'],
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
    fwrite($pipes[0], json_encode(['site' => $site, 'case' => $case, 'tools' => $tools], JSON_THROW_ON_ERROR));
    fclose($pipes[0]);
    $actual = stream_get_contents($pipes[1]);
    $errors = stream_get_contents($pipes[2]);
    fclose($pipes[1]);
    fclose($pipes[2]);
    if (proc_close($process) !== 0 || $actual === false || $errors === false) {
        throw new RuntimeException("Cannot render {$case}. {$errors}");
    }
    return [$actual, $errors];
}

$following = '<h2 id="extra">More tools</h2><p>Extra content</p>';
foreach ([
    'installed page' => [],
    'translated headings' => ['translations' => [
        'Secure passwordless API call' => 'Accès à l’API',
        'Prefix-n-Shorten' => 'Préfixe',
    ]],
    'following section' => ['changes' => ['</main>' => $following . '</main>'], 'preserve' => $following],
    'missing heading' => ['changes' => ['<h2>Secure passwordless API call</h2>' => ''], 'fallback' => true],
    'missing example' => ['changes' => ['?signature=' => '?token='], 'fallback' => true],
    'missing end' => ['changes' => ['</main>' => ''], 'fallback' => true],
] as $name => $variant) {
    [$html, $errors] = runRequest($site, case: 'tools', tools: $variant);
    if ($errors !== '') {
        throw new RuntimeException("Tools ({$name}) emitted warnings. {$errors}");
    }
    $prefix = $variant['translations']['Prefix-n-Shorten'] ?? 'Prefix-n-Shorten';
    $beforeFooter = strstr($html, needle: '<footer', before_needle: true);
    $expectMainEnd = ($variant['changes']['</main>'] ?? null) !== '';
    check(
        $beforeFooter !== false
        && str_contains($beforeFooter, 'class="bookmarklet"')
        && str_contains($beforeFooter, $prefix)
        && str_contains($beforeFooter, '</main>') === $expectMainEnd
        && str_contains($html, '</footer>'),
        "Tools ({$name}) preserves bookmarklets, prefix instructions and footer",
    );
    if (($variant['preserve'] ?? null) !== null) {
        check(str_contains($html, $variant['preserve']), name: 'preserve the following Tools section');
    }
    if ($variant['fallback'] ?? false) {
        check(
            !str_contains($html, 'service account')
            && str_contains($html, 'yourls-api.php?timestamp=')
            && str_contains($html, '<strong><code></code></strong>'),
            "Tools ({$name}) keeps the original section without the browser credential",
        );
        continue;
    }
    check(
        substr_count($html, needle: 'service account') === 1
        && !str_contains($html, 'yourls-api.php?')
        && !str_contains($html, 'signature='),
        "Tools ({$name}) replaces both API examples with service account guidance",
    );
}

foreach ([
    'activate' => 'activated',
    'refuse activation' => 'refused',
    'missing assertion' => '403',
    'invalid assertion' => '403',
    'malformed payload' => '403',
    'null payload' => '403',
    'unknown key' => '403',
    'unknown key after refresh' => '403',
    'failed refresh' => '503',
    'storage failure' => '503',
    'malformed refresh' => '503',
    'refresh cooldown' => '503',
    'unconfigured' => '503',
    'public mode' => '503',
    'invalid audience setting' => '503',
    'admin' => $claims['email'],
    'stats' => $claims['email'],
    'api signature' => 'api-service',
    'api timestamp' => 'api-service',
    'same identity' => 'suppressed',
    'logout' => '/cdn-cgi/access/logout',
    'logout shared nonce' => '403',
    'bookmarklet' => 'confirm',
    'bookmarklet jsonp' => 'instant disabled',
    'bookmarklet forged nonce' => 'confirm',
    'bookmarklet confirmed' => 'proceed',
] as $case => $expected) {
    [$actual, $errors] = runRequest($site, $case);
    if ($actual !== $expected) {
        throw new RuntimeException("{$case} returned [{$actual}] instead of [{$expected}]. {$errors}");
    }
    if ($case === 'failed refresh') {
        check(
            str_contains($errors, 'RuntimeException (Unable to refresh signing keys.)')
            && str_contains($errors, 'RuntimeException (Unable to fetch signing keys (HTTP 503).)'),
            name: 'log why a key refresh failed',
        );
    }
    if ($case === 'unconfigured') {
        check(str_contains($errors, 'Missing Cloudflare Access configuration'), name: 'log a configuration error');
    }
    if ($case === 'storage failure') {
        check(
            str_contains($errors, 'verification unavailable: UnexpectedValueException')
            && !str_contains($errors, 'Unreadable option.'),
            name: 'log the outage class without the exception message',
        );
    }
    check(true, "YOURLS request: {$case}");
}
