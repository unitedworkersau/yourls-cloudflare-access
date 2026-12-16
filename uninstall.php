<?php

declare(strict_types=1);

// YOURLS runs this file only when an administrator deactivates the plugin. YOURLS
// removing a plugin it cannot load does not run it.
if (!defined('YOURLS_ABSPATH')) {
    exit();
}

yourls_delete_option('uwu_cloudflare_access_jwks');
yourls_delete_option('uwu_cloudflare_access_jwks_failure');
// Tell the deploy guard not to switch a deliberate deactivation back on.
yourls_update_option('uwu_cloudflare_access_deactivated', time());
