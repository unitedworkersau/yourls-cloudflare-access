<?php

declare(strict_types=1);

namespace UnitedWorkers\YourlsAccess;

use Throwable;

final readonly class VerificationUnavailable
{
    /** @var class-string<Throwable> */
    public string $cause;

    public function __construct(Throwable $cause)
    {
        // Retain the exception class for diagnostics without keeping a token or stack trace.
        $this->cause = $cause::class;
    }
}
