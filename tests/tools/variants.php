<?php

declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    exit();
}

/** @var array{tools: array{translations?: array<string, string>, changes?: array<string, string>}} $request */
$translations = $request['tools']['translations'] ?? [];
if ($translations !== []) {
    yourls_add_filter('translate', static fn(string $text) => $translations[$text] ?? $text);
}

$changes = $request['tools']['changes'] ?? [];
if ($changes !== []) {
    // Register after authentication so this buffer changes the installed output before the plugin sees it.
    yourls_add_action('auth_successful', static function () use ($changes) {
        yourls_add_action(
            'social_bookmarklet_buttons_after',
            static function () use ($changes) {
                ob_start(static fn(string $html): string => strtr($html, $changes));
            },
            PHP_INT_MAX,
        );
    });
}
