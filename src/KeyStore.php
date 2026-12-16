<?php

declare(strict_types=1);

namespace UnitedWorkers\YourlsAccess;

use Closure;

interface KeyStore
{
    public function read(string $name): mixed;

    /** Read the stored value, bypassing any per-request cache. */
    public function readFresh(string $name): mixed;

    public function write(string $name, array $value): void;

    /**
     * Run a key refresh while holding a lock shared by concurrent requests.
     *
     * @template T
     * @param Closure(): T $work
     * @return T
     */
    public function exclusive(Closure $work): mixed;
}
