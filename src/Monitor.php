<?php

declare(strict_types=1);

namespace HealthCheck;

use HealthCheck\Checks\DkimCheck;
use HealthCheck\Checks\DmarcCheck;
use HealthCheck\Checks\DnsCheck;
use HealthCheck\Checks\HttpCheck;
use HealthCheck\Checks\LinkCheck;
use HealthCheck\Checks\SpfCheck;
use HealthCheck\Checks\SslCheck;
use HealthCheck\Net\CertSource;
use HealthCheck\Net\CurlTransport;
use HealthCheck\Net\Fetcher;
use HealthCheck\Net\Guard;
use HealthCheck\Net\Resolver;
use HealthCheck\Net\StreamCertSource;
use HealthCheck\Net\SystemResolver;
use HealthCheck\Net\Transport;

/** Runs the checks of one site. It stores nothing and sends nothing. */
final class Monitor
{
    private readonly Fetcher $fetcher;

    public function __construct(
        private readonly Resolver $resolver,
        Transport $transport,
        private readonly CertSource $certificates,
        private readonly Guard $guard,
        private readonly int $slowMs = 3000,
        private readonly int $sslWarnDays = 14,
        private readonly int $maxPages = 5,
        private readonly int $maxLinks = 50,
        private readonly int $linkDelayMs = 300,
        private readonly int $linkBudgetSeconds = 120,
    ) {
        $this->fetcher = new Fetcher($guard, $transport);
    }

    /** The monitor with real DNS, HTTP and TLS. */
    public static function create(?Config $config = null): self
    {
        $limit = static fn (string $name, int $default): int => $config?->limit($name) ?? $default;
        $resolver = new SystemResolver();
        $timeout = $limit('timeout', 10);

        return new self(
            $resolver,
            new CurlTransport($config?->userAgent ?? Config::defaultUserAgent(), $timeout, $config?->caFile),
            new StreamCertSource($timeout, $config?->caFile),
            new Guard($resolver),
            $limit('slow_ms', 3000),
            $limit('ssl_warn_days', 14),
            $limit('max_pages', 5),
            $limit('max_links', 50),
            $limit('link_delay_ms', 300),
            $limit('link_budget_seconds', 120),
        );
    }

    /**
     * The names of the checks this site has.
     *
     * @return list<string>
     */
    public static function checkNames(Site $site): array
    {
        $names = ['http', 'dns'];
        if ($site->url->scheme === 'https') {
            $names[] = 'ssl';
        }
        if ($site->emailChecks && $site->emailDomain !== null) {
            $names[] = 'spf';
            foreach ($site->dkimSelectors as $selector) {
                $names[] = "dkim:$selector";
            }
            $names[] = 'dmarc';
        }
        if ($site->checkLinks) {
            $names[] = 'links';
        }

        return $names;
    }

    /** @return list<Result> */
    public function check(Site $site, bool $withLinks = true): array
    {
        $results = [];
        foreach (self::checkNames($site) as $name) {
            if ($name === 'links' && !$withLinks) {
                continue;
            }
            try {
                $results[] = $this->one($site, $name);
            } catch (\Throwable $e) {
                // One broken check must not stop the others, or the sites after this one.
                $results[] = new Result($name, Result::UNKNOWN, Text::clean('the check failed to run: ' . $e->getMessage()));
            }
        }

        return $results;
    }

    private function one(Site $site, string $name): Result
    {
        $url = $site->url;
        $domain = (string) $site->emailDomain;

        return match (true) {
            $name === 'http' => (new HttpCheck($this->fetcher, $this->slowMs))->run($url, $site->expectText),
            $name === 'dns' => (new DnsCheck($this->resolver))->run($url->host, $site->emailDomain),
            $name === 'ssl' => (new SslCheck($this->guard, $this->certificates, $this->sslWarnDays))->run($url),
            $name === 'spf' => (new SpfCheck($this->resolver))->run($domain),
            $name === 'dmarc' => (new DmarcCheck($this->resolver))->run($domain),
            $name === 'links' => (new LinkCheck(
                $this->fetcher,
                $this->maxPages,
                $this->maxLinks,
                $this->linkDelayMs,
                $this->linkBudgetSeconds,
            ))->run($url),
            default => (new DkimCheck($this->resolver))->run($domain, substr($name, strlen('dkim:'))),
        };
    }
}
