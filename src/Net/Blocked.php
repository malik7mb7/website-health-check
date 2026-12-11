<?php

declare(strict_types=1);

namespace HealthCheck\Net;

/** The guard refused a host, or could not resolve it. */
final class Blocked extends \RuntimeException
{
    /** The name has no address. */
    public const DNS = 'dns';
    /** The DNS lookup itself failed on this server, so nothing is known about the name. */
    public const LOOKUP = 'lookup';
    public const UNSAFE = 'unsafe';

    public function __construct(string $message, public readonly string $reason)
    {
        parent::__construct($message);
    }
}
