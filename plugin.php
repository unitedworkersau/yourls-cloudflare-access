<?php

/*
 * Plugin Name: Cloudflare Access
 * Plugin URI: https://github.com/unitedworkersau/yourls-cloudflare-access
 * Description: Sign in to YOURLS with a verified Cloudflare Access application identity.
 * Version: 1.0.0
 * Author: Rajan Dangi
 * Author URI: mailto:rajan.dangi@unitedworkers.org.au
 * Author Email: rajan.dangi@unitedworkers.org.au
 * Requires PHP: 8.3
 * License: Proprietary
 */

declare(strict_types=1);

namespace UnitedWorkers\YourlsAccess;

use RuntimeException;
use Throwable;

if (!defined('YOURLS_ABSPATH')) {
    exit();
}

function accessSetting(mixed $value): string
{
    if (!is_string($value)) {
        throw new RuntimeException('Cloudflare Access settings must be strings.');
    }
    return $value;
}

function verifyRequest(?SigningKeys $keys = null): string|SignInDenied|VerificationUnavailable
{
    static $email;
    if ($email !== null) {
        return $email;
    }

    if (
        PHP_VERSION_ID < 80_300
        || !defined('YOURLS_PRIVATE')
        || YOURLS_PRIVATE !== true
        || !defined('YOURLS_CF_ACCESS_TEAM_DOMAIN')
        || !defined('YOURLS_CF_ACCESS_AUD')
        || !is_readable(__DIR__ . '/vendor/autoload.php')
    ) {
        throw new RuntimeException('Missing Cloudflare Access configuration or dependencies.');
    }
    require_once __DIR__ . '/vendor/autoload.php';
    $access = new Access(
        accessSetting(YOURLS_CF_ACCESS_TEAM_DOMAIN),
        accessSetting(YOURLS_CF_ACCESS_AUD),
        $keys ?? new SigningKeys(),
    );
    $result = $access->verify($_SERVER['HTTP_CF_ACCESS_JWT_ASSERTION'] ?? '');
    if (is_string($result)) {
        $email = $result;
    }
    return $result;
}

// YOURLS includes a new plugin after plugins_loaded during activation. Refuse
// to switch authentication until the current administrator can use Access.
if (yourls_did_action('plugins_loaded')) {
    try {
        $verified = is_string(verifyRequest());
    } catch (Throwable) {
        $verified = false;
    }
    if (!$verified) {
        throw new RuntimeException(
            'Check PHP 8.3+, private mode, Composer, team domain and AUD. Activate through the protected Access application.',
        );
    }
}

function authenticate(mixed $previous, ?SigningKeys $keys = null): mixed
{
    if (yourls_is_API() || !yourls_is_admin() && !yourls_is_infos()) {
        return $previous;
    }

    try {
        $email = verifyRequest($keys);
    } catch (Throwable $throwable) {
        unavailable($throwable::class);
    }
    if ($email instanceof SignInDenied) {
        deny(403, message: 'A valid Cloudflare Access sign-in is required.');
    }
    if ($email instanceof VerificationUnavailable) {
        unavailable($email->cause);
    }

    if (($_GET['action'] ?? null) === 'logout') {
        $nonce = $_POST['nonce'] ?? $_GET['nonce'] ?? '';
        yourls_verify_nonce('admin_logout', is_string($nonce) ? $nonce : '', user: 'logout');
        yourls_do_action('logout');
        yourls_store_cookie('');
        yourls_redirect('/cdn-cgi/access/logout', code: 302);
        exit();
    }

    if (defined('YOURLS_USER') && YOURLS_USER !== $email) {
        deny(403, message: 'Conflicting login identity.');
    }
    yourls_add_filter('auth_signature', __NAMESPACE__ . '\\filterSignature', PHP_INT_MAX, accepted_args: 2);
    yourls_add_action('social_bookmarklet_buttons_after', __NAMESPACE__ . '\\startToolsNotice', PHP_INT_MAX);
    if (!defined('YOURLS_USER')) {
        yourls_set_user($email);
        yourls_do_action('login');
    }
    return true;
}

function filterSignature(string $signature, string|false $username): string
{
    return $username === YOURLS_USER ? '' : $signature;
}

// YOURLS 1.10.6 has no hook for the API section. Buffer only the tail of Tools
// and locate the example URL so translated headings work without changing privacy.
function startToolsNotice(): void
{
    ob_start(static function (string $html): string {
        $example = strpos($html, needle: '/yourls-api.php?signature=');
        if ($example === false) {
            return $html;
        }
        $start = strrpos(substr($html, offset: 0, length: $example), needle: '<h2>');
        $end = strpos($html, needle: '</main>', offset: $example);
        if ($start === false || $end === false) {
            return $html;
        }
        $nextHeading = strpos($html, needle: '<h2>', offset: $example);
        $end = $nextHeading === false ? $end : min($end, $nextHeading);
        $notice =
            '<h2>API access</h2><p>For API requests, use a dedicated service account configured in YOURLS. '
            . 'Cloudflare Access sign-in does not provide a YOURLS API token.</p>';
        return substr_replace($html, $notice, $start, max(0, $end - $start));
    });
}

function unavailable(string $cause): never
{
    error_log('YOURLS Cloudflare Access verification unavailable: ' . $cause);
    deny(503, message: 'Cloudflare Access verification is unavailable.');
}

function deny(int $status, string $message): never
{
    http_response_code($status);
    header('Cache-Control: no-store');
    header('Content-Type: text/plain; charset=utf-8');
    exit($message);
}

// Keep the admin protected even if private mode is accidentally changed later.
yourls_add_filter(
    'is_private',
    static fn($private) => yourls_is_admin() ? true : $private,
    PHP_INT_MAX,
    accepted_args: 1,
);

// Load the verifier lazily so public redirects never need Composer or a key fetch.
yourls_add_filter('shunt_is_valid_user', __NAMESPACE__ . '\\authenticate', PHP_INT_MAX, accepted_args: 1);
