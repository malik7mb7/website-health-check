<?php

declare(strict_types=1);

namespace HealthCheck\Net;

interface CertSource
{
    /**
     * @return array{expires: int, issuer: string, error: ?string} "error" says why the certificate is not trusted
     * @throws \RuntimeException when no certificate could be read
     */
    public function certificate(string $host, string $ip, int $port): array;
}
