<?php

declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    exit;
}

function bootstrapYourls(string $core, string $team, ?string $audience): void
{
    global $yourls_user_passwords;
    $yourls_user_passwords = [];
    define('YOURLS_ABSPATH', $core);
    define('YOURLS_INC', $core . '/includes');
    define('YOURLS_PRIVATE', true);
    define('YOURLS_SITE', 'https://example.org');
    define('YOURLS_COOKIEKEY', bin2hex(random_bytes(32)));
    define('YOURLS_CF_ACCESS_TEAM_DOMAIN', $team);
    if ($audience !== null) {
        define('YOURLS_CF_ACCESS_AUD', $audience);
    }
    $_SERVER['SERVER_PROTOCOL'] = 'HTTP/1.1';
    $_SERVER['HTTPS'] = 'on';
    require YOURLS_INC . '/functions-plugins.php';
    require YOURLS_INC . '/functions.php';
    require YOURLS_INC . '/functions-links.php';
    require YOURLS_INC . '/functions-auth.php';
}
