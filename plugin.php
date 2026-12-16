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

// uninstall.php sets this when an administrator deactivates the plugin, so the
// deploy guard (uwu-config/check-access-plugin.php) does not switch it back on.
const DEACTIVATED_OPTION = 'uwu_cloudflare_access_deactivated';

const BOOKMARKLET_NONCE = 'cf_access_nonce';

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
        unavailable(failureCause($throwable));
    }
    if ($email instanceof SignInDenied) {
        deny(403, message: 'A valid Cloudflare Access sign-in is required.');
    }
    if ($email instanceof VerificationUnavailable) {
        unavailable($email->cause);
    }

    if (($_GET['action'] ?? null) === 'logout') {
        $nonce = $_POST['nonce'] ?? $_GET['nonce'] ?? '';
        // Core binds the logout nonce to a shared user. bindLogoutNonce() binds it to this identity.
        yourls_verify_nonce('admin_logout', is_string($nonce) ? $nonce : '', user: $email);
        yourls_do_action('logout');
        yourls_store_cookie('');
        yourls_redirect('/cdn-cgi/access/logout', code: 302);
        exit();
    }

    if (defined('YOURLS_USER') && YOURLS_USER !== $email) {
        deny(403, message: 'Conflicting login identity.');
    }
    if (!defined('YOURLS_USER')) {
        yourls_set_user($email);
        yourls_do_action('login');
    }
    signedIn($email);
    return true;
}

// Without Composer the autoloader is absent, so fall back to the class name.
function failureCause(Throwable $throwable): string
{
    return class_exists(VerificationUnavailable::class)
        ? VerificationUnavailable::describe($throwable)
        : $throwable::class;
}

// Register request-scoped hooks once Access has verified the identity.
function signedIn(string $email): void
{
    static $registered = false;
    if ($registered) {
        return;
    }
    $registered = true;
    yourls_add_filter('auth_signature', __NAMESPACE__ . '\\filterSignature', PHP_INT_MAX, accepted_args: 2);
    yourls_add_action('social_bookmarklet_buttons_after', YourlsTools::class . '::startNotice', PHP_INT_MAX);
    yourls_add_filter(
        'logout_link',
        static fn(string $html): string => bindLogoutNonce($html, $email),
        PHP_INT_MAX,
        accepted_args: 1,
    );
    yourls_add_action('bookmarklet', __NAMESPACE__ . '\\confirmBookmarklet', priority: 1);
    // Core trusts signed-in users to fetch titles from private hosts. Keep the SSRF check on.
    yourls_add_filter('restrict_remote_title_fetch', static fn(): bool => true, PHP_INT_MAX, accepted_args: 1);
    clearLegacyCookie();
    preventCaching();
}

// Core sends no-cache on admin pages and nothing on private statistics. Send no-store on both.
function preventCaching(): void
{
    if (headers_sent()) {
        return;
    }
    header('Cache-Control: no-store, private');
    // Core sets its own Cache-Control later on admin pages. Restate ours as the headers go out.
    header_register_callback(static function (): void {
        header('Cache-Control: no-store, private');
    });
}

// Access replaces the YOURLS login cookie. Expire any cookie left from password sign-in.
function clearLegacyCookie(): void
{
    if (!headers_sent() && ($_COOKIE[yourls_cookie_name()] ?? null) !== null) {
        yourls_store_cookie('');
    }
}

function bindLogoutNonce(string $html, string $email): string
{
    $shared = 'nonce=' . yourls_create_nonce('admin_logout', user: 'logout');
    return str_replace($shared, 'nonce=' . yourls_create_nonce('admin_logout', user: $email), $html);
}

// Core creates bookmarklet links from a plain GET request, so any site could make a signed-in
// browser create one. Require a confirmation carrying a nonce bound to the signed-in identity.
function confirmBookmarklet(): void
{
    $nonce = $_GET[BOOKMARKLET_NONCE] ?? null;
    if (is_string($nonce) && hash_equals(yourls_create_nonce('cf_access_bookmarklet'), $nonce)) {
        return;
    }
    header('X-Frame-Options: DENY');
    header("Content-Security-Policy: frame-ancestors 'none'");
    if (($_GET['jsonp'] ?? null) === 'yourls') {
        yourls_content_type_header('application/javascript');
        exit("yourls_callback({'short_url':'','message':'Instant bookmarklets are disabled. Use Shorten instead.'});");
    }
    $fields = '';
    foreach ($_GET as $name => $value) {
        if (!is_string($name) || !is_string($value) || $name === BOOKMARKLET_NONCE) {
            continue;
        }
        $fields .=
            '<input type="hidden" name="' . yourls_esc_attr($name) . '" value="' . yourls_esc_attr($value) . '">';
    }
    $url = $_GET['u'] ?? implode('', array_filter(
        [$_GET['up'] ?? '', $_GET['us'] ?? '', $_GET['ur'] ?? ''],
        is_string(...),
    ));
    yourls_content_type_header('text/html');
    printf(
        '<!DOCTYPE html><html><head><meta charset="utf-8"><title>%1$s</title></head><body>'
        . '<h1>%1$s</h1><p><code>%2$s</code></p><form method="get" action="%3$s">%4$s'
        . '<input type="hidden" name="%5$s" value="%6$s"><button type="submit">%1$s</button></form></body></html>',
        yourls_esc_html('Create short link'),
        yourls_esc_html(is_string($url) ? $url : ''),
        yourls_esc_attr(yourls_admin_url('index.php')),
        $fields,
        BOOKMARKLET_NONCE,
        yourls_esc_attr(yourls_create_nonce('cf_access_bookmarklet')),
    );
    exit();
}

function filterSignature(string $signature, string|false $username): string
{
    return $username === YOURLS_USER ? '' : $signature;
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

// A deliberate reactivation clears the marker left by uninstall.php.
yourls_add_action('activated_' . basename(__DIR__) . '/plugin.php', static fn() => yourls_delete_option(
    DEACTIVATED_OPTION,
));

// Load the verifier lazily so public redirects never need Composer or a key fetch.
yourls_add_filter('shunt_is_valid_user', __NAMESPACE__ . '\\authenticate', PHP_INT_MAX, accepted_args: 1);
