<?php

declare(strict_types=1);

namespace HealthCheck\Net;

/** Requests with redirects. Every hop passes the guard again. */
final class Fetcher
{
    public function __construct(
        private readonly Guard $guard,
        private readonly Transport $transport,
        private readonly int $maxRedirects = 5,
    ) {
    }

    /**
     * @param Url|null $home the monitored site: besides 80 and 443, only its own port on its own host is allowed
     */
    public function fetch(Url $url, string $method = 'GET', ?Url $home = null): Response
    {
        $home ??= $url;
        $total = 0;
        for ($hop = 0; $hop <= $this->maxRedirects; $hop++) {
            if (!in_array($url->port, [80, 443], true) && !($url->host === $home->host && $url->port === $home->port)) {
                return new Response(0, (string) $url, ms: $total, error: "port {$url->port} is not allowed", errorKind: 'unsafe');
            }
            try {
                $ips = $this->guard->addresses($url->host);
            } catch (Blocked $e) {
                return new Response(0, (string) $url, ms: $total, error: $e->getMessage(), errorKind: $e->reason);
            }
            $response = $this->transport->send($url, $ips, $method);
            $total += $response->ms;
            if (!in_array($response->status, [301, 302, 303, 307, 308], true) || $response->location === null) {
                return new Response(
                    $response->status,
                    $response->url,
                    $response->body,
                    $response->contentType,
                    $response->location,
                    $total,
                    $response->error,
                    $response->errorKind,
                );
            }
            $next = $url->resolve($response->location);
            // mailto:, tel: and the like are not broken pages, just not something to request.
            if ($next === null && preg_match('~^(?!https?:)[a-z][a-z0-9+.\-]*:~i', $response->location)) {
                return new Response($response->status, (string) $url, ms: $total, error: 'redirect to a non-web address', errorKind: 'unsafe');
            }
            if ($next === null) {
                return new Response($response->status, (string) $url, ms: $total, error: 'redirect to a URL that cannot be followed', errorKind: 'redirects');
            }
            $url = $next;
        }

        return new Response(0, (string) $url, ms: $total, error: "more than {$this->maxRedirects} redirects", errorKind: 'redirects');
    }
}
