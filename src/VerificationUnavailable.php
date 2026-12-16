<?php

declare(strict_types=1);

namespace UnitedWorkers\YourlsAccess;

use Throwable;

final readonly class VerificationUnavailable
{
    public string $cause;

    public function __construct(Throwable $cause)
    {
        $this->cause = self::describe($cause);
    }

    // List the exception chain without a token or stack trace. Library and storage
    // messages may contain request data, so only this plugin's own messages are kept.
    public static function describe(Throwable $throwable): string
    {
        $root = dirname(__DIR__) . DIRECTORY_SEPARATOR;
        $parts = [];
        for ($current = $throwable; $current instanceof Throwable; $current = $current->getPrevious()) {
            $file = $current->getFile();
            $own = $file === $root . 'plugin.php' || str_starts_with($file, $root . 'src' . DIRECTORY_SEPARATOR);
            $parts[] = $own ? $current::class . ' (' . $current->getMessage() . ')' : $current::class;
        }
        return implode(' <- ', $parts);
    }
}
