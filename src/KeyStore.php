<?php

declare(strict_types=1);

namespace UnitedWorkers\YourlsAccess;

interface KeyStore
{
    /** @return array<array-key, mixed> empty when nothing usable is stored */
    public function read(string $name): array;

    public function write(string $name, array $value): void;
}
