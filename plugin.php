<?php
/*
Plugin Name: Cloudflare Access
Plugin URI: https://github.com/unitedworkersau/yourls-cloudflare-access
Description: Sign in to YOURLS with a verified Cloudflare Access application identity.
Version: 1.0.0
Author: Rajan Dangi
Author URI: mailto:rajan.dangi@unitedworkers.org.au
Author Email: rajan.dangi@unitedworkers.org.au
Requires PHP: 8.3
License: Proprietary
*/

declare(strict_types=1);

namespace UnitedWorkers\YourlsAccess;

use RuntimeException;
use Throwable;
use UnexpectedValueException;

if (!defined('YOURLS_ABSPATH')) {
    exit;
}

function verifiedEmail(): string
{
    static $email;
    if (isset($email)) {
        return $email;
    }

    if (PHP_VERSION_ID < 80300 || !defined('YOURLS_PRIVATE') || YOURLS_PRIVATE !== true
        || !defined('YOURLS_CF_ACCESS_TEAM_DOMAIN') || !defined('YOURLS_CF_ACCESS_AUD')
        || !is_readable(__DIR__ . '/vendor/autoload.php')) {
        throw new RuntimeException('Missing Cloudflare Access configuration or dependencies.');
    }
    require_once __DIR__ . '/vendor/autoload.php';
    $access = new Access(YOURLS_CF_ACCESS_TEAM_DOMAIN, YOURLS_CF_ACCESS_AUD);
    return $email = $access->email($_SERVER['HTTP_CF_ACCESS_JWT_ASSERTION'] ?? '');
}

// YOURLS includes a new plugin after plugins_loaded during activation. Refuse
// to switch authentication until the current administrator can use Access.
if (yourls_did_action('plugins_loaded')) {
    try {
        verifiedEmail();
    } catch (Throwable) {
        throw new RuntimeException('Check PHP 8.3+, private mode, Composer, team domain and AUD. Activate through the protected Access application.');
    }
}

function authenticate(mixed $previous): mixed
{
    if (yourls_is_API() || (!yourls_is_admin() && !yourls_is_infos())) {
        return $previous;
    }

    try {
        $email = verifiedEmail();
    } catch (UnexpectedValueException) {
        deny(403, 'A valid Cloudflare Access sign-in is required.');
    } catch (Throwable $error) {
        error_log('YOURLS Cloudflare Access verification unavailable: ' . $error::class);
        deny(503, 'Cloudflare Access verification is unavailable.');
    }

    if (isset($_GET['action']) && $_GET['action'] === 'logout') {
        yourls_verify_nonce('admin_logout', $_REQUEST['nonce'] ?? '', 'logout');
        yourls_do_action('logout');
        yourls_store_cookie('');
        yourls_redirect('/cdn-cgi/access/logout', 302);
        exit;
    }

    if (defined('YOURLS_USER') && YOURLS_USER !== $email) {
        deny(403, 'Conflicting login identity.');
    }
    if (!defined('YOURLS_USER')) {
        yourls_set_user($email);
        // The Tools page must never publish a local API credential for this identity.
        yourls_add_filter('auth_signature', static fn (): string => '', PHP_INT_MAX);
        yourls_do_action('login');
    }
    return true;
}

function deny(int $status, string $message): never
{
    http_response_code($status);
    header('Cache-Control: no-store');
    header('Content-Type: text/plain; charset=utf-8');
    exit($message);
}

// Keep the admin protected even if private mode is accidentally changed later.
yourls_add_filter('is_private', static fn ($private) => yourls_is_admin() || $private, PHP_INT_MAX, 1);

// Load the verifier lazily so public redirects never need Composer or a key fetch.
yourls_add_filter('shunt_is_valid_user', __NAMESPACE__ . '\\authenticate', PHP_INT_MAX, 1);
