<?php

declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    exit();
}

// Load the installed core and our db.php drop-in, then stop before loading site options or plugins.
define('YOURLS_USERDIR', __DIR__);
define('YOURLS_FAST_INIT', value: true);
define('YOURLS_DB_HOST', value: 'unused.invalid');
define('YOURLS_DB_NAME', value: 'unused');
define('YOURLS_DB_USER', value: '');
define('YOURLS_DB_PASS', value: '');
define('YOURLS_DB_PREFIX', value: 'test_');
