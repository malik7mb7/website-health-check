<?php

declare(strict_types=1);

namespace HealthCheck;

/** The outcome of one check. */
final class Result
{
    public const OK = 'ok';
    public const WARN = 'warn';
    public const FAIL = 'fail';
    /** The check could not run (for example a DNS server did not answer). Never alerts. */
    public const UNKNOWN = 'unknown';

    /** @param array<string, mixed> $data */
    public function __construct(
        public readonly string $check,
        public readonly string $status,
        public readonly string $message,
        public readonly array $data = [],
    ) {
    }

    /** @return array{check: string, status: string, message: string, data: array<string, mixed>} */
    public function toArray(): array
    {
        return ['check' => $this->check, 'status' => $this->status, 'message' => $this->message, 'data' => $this->data];
    }
}
