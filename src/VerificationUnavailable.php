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

    // For the server log only, never the browser. No message in the chain can quote the token:
    // php-jwt uses fixed or OpenSSL messages, and storage and download errors never see it.
    public static function describe(Throwable $throwable): string
    {
        $parts = [];
        for ($current = $throwable; $current instanceof Throwable; $current = $current->getPrevious()) {
            $parts[] = $current::class . ' (' . $current->getMessage() . ')';
        }
        return implode(' <- ', $parts);
    }
}
