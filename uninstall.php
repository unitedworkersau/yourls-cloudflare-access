<?php

declare(strict_types=1);

use UnitedWorkers\YourlsAccess\SigningKeyCache;

// YOURLS runs this file only when an administrator deactivates the plugin. YOURLS
// removing a plugin it cannot load does not run it.
if (!defined('YOURLS_ABSPATH')) {
    exit();
}

// Signing in to the admin through this plugin loaded Composer's autoloader.
yourls_delete_option(SigningKeyCache::SET_OPTION);
yourls_delete_option(SigningKeyCache::FAILURE_OPTION);
// Tell the deploy guard not to switch a deliberate deactivation back on.
yourls_update_option('uwu_cloudflare_access_deactivated', time());
