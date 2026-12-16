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

    // For the server log only, never the browser. Stack traces are left out, and no message
    // in the chain quotes the token: php-jwt never puts it in an exception message.
    public static function describe(Throwable $throwable): string
    {
        $parts = [];
        for ($current = $throwable; $current instanceof Throwable; $current = $current->getPrevious()) {
            $parts[] = $current::class . ' (' . $current->getMessage() . ')';
        }
        return implode(' <- ', $parts);
    }
}
