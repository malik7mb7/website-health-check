<?php

declare(strict_types=1);

namespace HealthCheck\Net;

interface Resolver
{
    /**
     * Look up one record type: A, AAAA, MX, NS or TXT.
     *
     * @return list<string>|null the record values; [] when there are none; null when the lookup failed
     */
    public function lookup(string $name, string $type): ?array;
}
