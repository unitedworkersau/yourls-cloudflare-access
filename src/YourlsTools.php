<?php

declare(strict_types=1);

namespace UnitedWorkers\YourlsAccess;

final class YourlsTools
{
    private const string NOTICE =
        '<h2>API access</h2><p>For API requests, use a dedicated service account configured in YOURLS. '
            . 'Cloudflare Access sign-in does not provide a YOURLS API token.</p>';

    // YOURLS 1.10.6 has no API section hook. Buffer only the tail after the bookmarklet buttons.
    public static function startNotice(): void
    {
        $heading = '<h2>' . yourls__('Secure passwordless API call') . '</h2>';
        ob_start(static fn(string $html): string => self::replaceExamples($html, $heading));
    }

    private static function replaceExamples(string $html, string $heading): string
    {
        $start = strpos($html, $heading);
        $end = strpos($html, needle: '</main>');
        if ($start === false || $end === false || $start >= $end) {
            return $html;
        }

        // Require the example inside this section. Never consume a neighbouring section on template drift.
        $next = [];
        if (preg_match('/<h2\b/i', $html, $next, PREG_OFFSET_CAPTURE, $start + strlen($heading))) {
            $end = min($end, $next[0][1]);
        }
        $example = strpos($html, needle: '/yourls-api.php?signature=', offset: $start);
        if ($example === false || $example >= $end) {
            return $html;
        }

        return substr_replace($html, self::NOTICE, $start, max(0, $end - $start));
    }
}
