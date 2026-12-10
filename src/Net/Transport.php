<?php

declare(strict_types=1);

namespace HealthCheck\Net;

interface Transport
{
    /**
     * One request, no redirects.
     *
     * @param list<string> $ips the only addresses the connection may use
     */
    public function send(Url $url, array $ips, string $method): Response;
}
