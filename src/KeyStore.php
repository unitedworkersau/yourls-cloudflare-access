<?php

declare(strict_types=1);

namespace UnitedWorkers\YourlsAccess;

use Closure;

interface KeyStore
{
    public function read(string $name): mixed;

    public function write(string $name, array $value): void;

    /**
     * Run a refresh so concurrent requests download the signing-key set once.
     *
     * Reads inside $work always see what other requests have stored. If the lock is
     * unavailable, $work still runs without it: only the single download is relaxed.
     *
     * @template T
     * @param Closure(): T $work
     * @return T
     */
    public function exclusive(Closure $work): mixed;
}
