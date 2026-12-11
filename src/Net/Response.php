<?php

declare(strict_types=1);

namespace HealthCheck\Net;

final class Response
{
    public function __construct(
        public readonly int $status,
        public readonly string $url,
        public readonly string $body = '',
        public readonly string $contentType = '',
        public readonly ?string $location = null,
        public readonly int $ms = 0,
        /** Set when there is no usable HTTP answer: why. */
        public readonly ?string $error = null,
        /** "dns", "lookup", "unsafe", "network" or "redirects" */
        public readonly ?string $errorKind = null,
    ) {
    }
}
