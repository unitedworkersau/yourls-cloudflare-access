<?php

declare(strict_types=1);

namespace UnitedWorkers\YourlsAccess;

use Closure;
use LogicException;
use RuntimeException;

if (PHP_SAPI !== 'cli') {
    exit();
}

// Only the signing-key clock advances. JWT claims still use the system clock.
final class KeyFixture implements KeyStore
{
    public int $now;
    public int $downloads = 0;
    public int $status = 200;
    public int $writesToFail = 0;
    public int $writesToThrow = 0;
    public int $locks = 0;
    /** Runs once inside the next lock, as another request refreshing keys would. */
    public ?Closure $whileLocked = null;
    /** @var array<string, array> */
    private array $options = [];

    public function __construct(
        private readonly string $team,
        public array $keys,
    ) {
        $this->now = time();
    }

    public function verifier(string $audience): Access
    {
        return new Access($this->team, $audience, $this->signingKeys());
    }

    public function signingKeys(): SigningKeys
    {
        return new SigningKeys($this, fn() => $this->now, $this->download(...));
    }

    /** @return array{int, string} */
    private function download(string $url): array
    {
        if ($url !== "https://{$this->team}/cdn-cgi/access/certs") {
            throw new LogicException('Unexpected key source');
        }
        ++$this->downloads;
        return [$this->status, json_encode(['keys' => $this->keys], JSON_THROW_ON_ERROR)];
    }

    public function read(string $name): mixed
    {
        return $this->options[$name] ?? false;
    }

    public function readFresh(string $name): mixed
    {
        return $this->read($name);
    }

    public function exclusive(Closure $work): mixed
    {
        ++$this->locks;
        $other = $this->whileLocked;
        $this->whileLocked = null;
        if ($other instanceof Closure) {
            $other();
        }
        return $work();
    }

    public function write(string $name, array $value): void
    {
        if ($this->writesToThrow > 0) {
            --$this->writesToThrow;
            throw new RuntimeException('Simulated storage error.');
        }
        if ($this->writesToFail > 0) {
            --$this->writesToFail;
            return;
        }
        $this->options[$name] = $value;
    }

    /** @return array<string, array> */
    public function snapshot(): array
    {
        return $this->options;
    }
}
