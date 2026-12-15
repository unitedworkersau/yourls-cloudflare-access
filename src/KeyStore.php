<?php

declare(strict_types=1);

namespace UnitedWorkers\YourlsAccess;

interface KeyStore
{
    public function read(string $name): mixed;

    public function write(string $name, array $value): void;
}
