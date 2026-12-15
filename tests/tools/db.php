<?php

declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    exit();
}

// YOURLS stores page context and menu entries on its lazy database wrapper.
require_once YOURLS_INC . '/class-mysql.php';
yourls_set_db(new YOURLS\Database\YDB('sqlite::memory:', '', '', []));
