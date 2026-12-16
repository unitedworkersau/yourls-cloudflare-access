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
function keyPair(string $kid, int $bits = 2048): array
{
    $private = openssl_pkey_new(['private_key_bits' => $bits, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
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
    'untrusted key host' => [
        'example.invalid',
        $aud,
        'YOURLS_CF_ACCESS_TEAM_DOMAIN must be a *.cloudflareaccess.com team domain.',
    ],
    'shared Quick Tunnel issuer' => [
        'cf-cloudflare-quicktunnels.cloudflareaccess.com',
        $aud,
        'YOURLS_CF_ACCESS_TEAM_DOMAIN must be a *.cloudflareaccess.com team domain, not the Quick Tunnel domain.',
    ],
    'empty audience' => [
        $team,
        '',
        'YOURLS_CF_ACCESS_AUD must be the application audience tag: 64 lowercase hex characters.',
    ],
] as $reason => [$domain, $audience, $message]) {
    try {
        new Access($domain, $audience);
        throw new RuntimeException("Accepted {$reason}");
    } catch (InvalidArgumentException $exception) {
        check($exception->getMessage() === $message, $reason);
    }
}
check($access->verify('') instanceof SignInDenied, name: 'missing token');
check($access->verify('malformed') instanceof SignInDenied, name: 'malformed token');
check(
    $access->verify(JWT::encode($claims, random_bytes(32), 'HS256', 'first')) instanceof SignInDenied,
    name: 'non-RSA algorithm',
);
[$header, , $signature] = explode('.', $token);
check(
    $access->verify("{$header}." . JWT::urlsafeB64Encode('{') . ".{$signature}") instanceof SignInDenied,
    name: 'invalid payload JSON is denied, not unavailable',
);
check($fixture->downloads === 0, name: 'invalid tokens trigger no key download');
check($access->verify($token) === $claims['email'], name: 'signed application identity');
check(
    $access->verify($token) === $claims['email'] && $fixture->downloads === 1,
    name: 'reuse the stored set without a download',
);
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
// Valid email syntax, but YOURLS renders the user in the menu without escaping.
check($access->verify($sign(['email' => '"<b>"@example.org']
+ $claims)) instanceof SignInDenied, name: 'email with HTML characters');
foreach (['iat', 'nbf'] as $claim) {
    check($access->verify($sign([$claim => time() + 5]
    + $claims)) === $claims['email'], "tolerate a fast {$claim} clock");
}
foreach (['aud', 'email', 'sub', 'exp', 'iat'] as $claim) {
    $partial = $claims;
    unset($partial[$claim]);
    check($access->verify($sign($partial)) instanceof SignInDenied, "missing {$claim}");
}
$rotated = JWT::encode($claims, $next, 'RS256', 'next');
$fixture->now += 59;
$fixture->keys = [$nextJwk, $jwk];
check(
    $access->verify($rotated) instanceof SignInDenied && $fixture->downloads === 1,
    name: 'unknown key at 59 seconds is denied without a refresh',
);
$fixture->now++;
check($access->verify($rotated) === $claims['email'] && $fixture->downloads === 2, name: 'rotate at 60 seconds');

$fixture->now += 3599;
$fixture->status = 503;
check($access->verify($token) === $claims['email'] && $fixture->downloads === 2, name: 'reuse at 3599 seconds');
$fixture->now++;
check(
    $access->verify($token) instanceof VerificationUnavailable,
    name: 'set lifetime ends at 3600 seconds and refresh unavailable',
);
$fixture->status = 200;
$fixture->keys = [$nextJwk];
$fixture->now += 59;
check(
    $access->verify($token) instanceof VerificationUnavailable && $fixture->downloads === 3,
    name: 'keys past their set lifetime stay unusable during the refresh cooldown',
);
$fixture->now++;
check($access->verify($token) instanceof SignInDenied, name: 'valid rotation retires the previous key');
check(
    $access->verify($rotated) === $claims['email'] && $fixture->downloads === 4,
    name: 'recover at one minute and reuse new key',
);

foreach ([
    'empty key list' => [],
    'non-object key alongside a usable key' => [$nextJwk, false],
    'missing exponent alongside a usable key' => [$nextJwk, array_diff_key($jwk, ['e' => true])],
] as $reason => $keys) {
    $fixture = new KeyFixture($team, [$jwk]);
    $access = $fixture->verifier($aud);
    $primed = $access->verify($token) === $claims['email'];
    // The original set lifetime ends one second before the refresh cooldown does.
    $fixture->now += 3541;
    $fixture->keys = $keys;
    check(
        $primed && $access->verify($rotated) instanceof VerificationUnavailable,
        "malformed refresh fails as unavailable ({$reason})",
    );
}
// Every malformed set fails the same way. Follow the last one through the refresh cooldown.
$fixture->keys = [$nextJwk];
check(
    $access->verify($rotated) instanceof VerificationUnavailable,
    name: 'deny unknown key during the refresh cooldown',
);
$fixture->now += 58;
check(
    $access->verify($token) === $claims['email'],
    name: 'a failed refresh keeps known keys until the set lifetime ends',
);
$fixture->now++;
check(
    $access->verify($token) instanceof VerificationUnavailable && $fixture->downloads === 2,
    name: 'a failed refresh does not extend the set lifetime',
);
$fixture->now++;
check(
    $access->verify($rotated) === $claims['email'] && $fixture->downloads === 3,
    name: 'refresh again when the cooldown ends',
);

foreach ([
    'unparsable key' => ['keys' => [false]],
    'download time as text' => ['fetched' => (string) time()],
] as $reason => $corruption) {
    $fixture = new KeyFixture($team, [$jwk]);
    $access = $fixture->verifier($aud);
    $access->verify($token);
    $fixture->write(SigningKeyCache::SET_OPTION, $corruption + $fixture->snapshot()[SigningKeyCache::SET_OPTION]);
    check(
        $access->verify($token) === $claims['email'] && $fixture->downloads === 2,
        "a corrupt stored set is refreshed ({$reason})",
    );
}

// php-jwt refuses to sign with a key under 2048 bits.
[$small, $smallJwk] = keyPair('small', bits: 1024);
$unsigned =
    JWT::urlsafeB64Encode(json_encode(['typ' => 'JWT', 'alg' => 'RS256', 'kid' => 'small'], JSON_THROW_ON_ERROR))
    . '.'
    . JWT::urlsafeB64Encode(json_encode($claims, JSON_THROW_ON_ERROR));
$smallSignature = '';
openssl_sign($unsigned, $smallSignature, $small, OPENSSL_ALGO_SHA256);
$smallToken = $unsigned . '.' . JWT::urlsafeB64Encode($smallSignature);
check((new KeyFixture($team, [$smallJwk]))
    ->verifier($aud)
    ->verify(
        $smallToken,
    ) instanceof VerificationUnavailable, name: 'an undersized signing key is unavailable, not a sign-in');

$fixture = new KeyFixture($team, [$jwk]);
$access = $fixture->verifier($aud);
$fixture->status = 503;
check($access->verify($token) instanceof VerificationUnavailable, name: 'first download unavailable');
$fixture->status = 200;
$fixture->now += 59;
check(
    $access->verify($token) instanceof VerificationUnavailable && $fixture->downloads === 1,
    name: 'no set and a failed refresh: wait out the refresh cooldown',
);

$fixture = new KeyFixture($team, [$jwk]);
$access = $fixture->verifier($aud);
$fixture->writesToFail = 1;
check(
    $access->verify($token) === $claims['email'] && $fixture->downloads === 1,
    name: 'a validated download works even if storing the set fails',
);
check(
    $fixture->verifier($aud)->verify($token) === $claims['email'] && $fixture->downloads === 2,
    name: 'refresh again without a cooldown when the set was not stored',
);

$fixture = new KeyFixture($team, [$jwk]);
$access = $fixture->verifier($aud);
$fixture->writesToFail = 1;
$fixture->status = 503;
$failed = $access->verify($token) instanceof VerificationUnavailable;
$fixture->status = 200;
check(
    $failed && $access->verify($token) === $claims['email'] && $fixture->downloads === 2,
    name: 'refresh again when no failure time could be stored',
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
\yourls_remove_filter('shunt_yourls_http_request', function_to_remove: 'refuseNetwork');
\yourls_add_filter('shunt_yourls_http_request', static fn() => 'Could not resolve host');
$offline = (new Access($team, $aud, new SigningKeys(new KeyFixture($team, []))))->verify($token);
check(
    $offline instanceof VerificationUnavailable
    && str_contains($offline->cause, 'Unable to download signing keys (no HTTP response)')
    && !str_contains($offline->cause, 'resolve host'),
    name: 'a download without an HTTP response is unavailable',
);
require __DIR__ . '/../plugin.php';
\yourls_do_action('plugins_loaded');
$default = \yourls_shunt_default();
$auth = static fn() => \yourls_apply_filter('shunt_is_valid_user', $default);
check($auth() === $default && !defined('YOURLS_USER'), name: 'public requests unchanged');
define('YOURLS_ADMIN', value: true);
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
check(
    \yourls_create_nonce('admin_logout', user: 'logout') === \yourls_create_nonce(
        'admin_logout',
        user: $claims['email'],
    ),
    name: 'bind the logout link to the signed-in identity',
);
check(\yourls_restrict_remote_title_fetch(), name: 'keep the title fetch SSRF check for signed-in users');

/** @return array{string, string} */
function runRequest(array $site, string $case, array $tools = []): array
{
    $pipes = [];
    $process = proc_open(
        [PHP_BINARY, '-d', 'error_log=php://stderr', __DIR__ . '/request.php'],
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
    $beforeFooter = (string) strstr($html, needle: '<footer', before_needle: true);
    check(
        str_contains($beforeFooter, 'class="bookmarklet"')
        && str_contains($beforeFooter, $prefix)
        && str_contains($beforeFooter, '</main>') === (($variant['changes']['</main>'] ?? null) !== '')
        && str_contains($html, '</footer>')
        && str_contains($html, $variant['preserve'] ?? ''),
        "Tools ({$name}) preserves bookmarklets, prefix instructions, later sections and footer",
    );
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

[$deactivation] = runRequest($site, case: 'deactivate');
check(
    $deactivation
    === "deleted uwu_cloudflare_access_jwks\ndeleted uwu_cloudflare_access_jwks_failure\n"
        . "set uwu_cloudflare_access_deactivated to int\n",
    name: 'deactivation deletes the stored signing-key set and failure',
);

$logged = [
    'refuse activation' => [
        'Cloudflare Access was not activated: sign-in denied. Activate through the protected Access application.',
    ],
    'failed refresh' => [
        'RuntimeException (Unable to refresh signing keys.)',
        'RuntimeException (Unable to download signing keys (HTTP 503).)',
    ],
    'unconfigured' => ['YOURLS_CF_ACCESS_TEAM_DOMAIN is not defined.'],
    'half-set settings' => ['YOURLS_CF_ACCESS_AUD is not defined.'],
    'public mode' => ['YOURLS_PRIVATE must be true.'],
    'invalid audience setting' => ['YOURLS_CF_ACCESS_AUD must be a string.'],
];
foreach ([
    'activate' => 'activated',
    'refuse activation' => 'refused',
    'missing assertion' => '403',
    'failed refresh' => '503',
    'storage failure' => '503',
    'unconfigured' => '503',
    'half-set settings' => '503',
    'public mode' => '503',
    'invalid audience setting' => '503',
    'admin' => $claims['email'],
    'stats' => $claims['email'],
    'api signature' => 'api-service',
    'conflicting identity' => '403',
    'logout' => '/cdn-cgi/access/logout',
    'logout shared nonce' => '403',
    'bookmarklet jsonp' => 'instant disabled',
    'bookmarklet forged nonce' => 'confirm',
    'bookmarklet confirmed' => 'proceed',
] as $case => $expected) {
    [$actual, $errors] = runRequest($site, $case);
    if ($actual !== $expected) {
        throw new RuntimeException("{$case} returned [{$actual}] instead of [{$expected}]. {$errors}");
    }
    foreach ($logged[$case] ?? [] as $message) {
        check(str_contains($errors, $message), "{$case} logs {$message}");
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
