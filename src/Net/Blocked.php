<?php

declare(strict_types=1);

namespace HealthCheck\Net;

/** The guard refused a host, or could not resolve it. */
final class Blocked extends \RuntimeException
{
    public const DNS = 'dns';
    public const UNSAFE = 'unsafe';

    public function __construct(string $message, public readonly string $reason)
    {
        parent::__construct($message);
    }
}
