<?php

declare(strict_types=1);

namespace HealthCheck\Checks;

use HealthCheck\Net\Guard;
use HealthCheck\Net\Resolver;
use HealthCheck\Result;
use HealthCheck\Text;

/** Address records of the site, and the name server and mail records of the domain. */
final class DnsCheck
{
    public function __construct(private readonly Resolver $resolver)
    {
    }

    public function run(string $host, ?string $domain): Result
    {
        if (filter_var($host, FILTER_VALIDATE_IP)) {
            return new Result('dns', Result::OK, 'the URL uses an IP address');
        }
        $a = $this->resolver->lookup($host, 'A');
        $aaaa = $this->resolver->lookup($host, 'AAAA');
        $addresses = array_merge($a ?? [], $aaaa ?? []);
        if ($addresses === []) {
            return $a === null || $aaaa === null
                ? new Result('dns', Result::UNKNOWN, "DNS lookup for $host failed")
                : new Result('dns', Result::FAIL, "$host has no A or AAAA record");
        }
        $data = ['addresses' => $addresses];
        $parts = [implode(', ', $addresses)];
        $status = Result::OK;
        if (array_filter($addresses, static fn (string $ip): bool => !Guard::isPublic($ip)) !== []) {
            $status = Result::WARN;
            array_unshift($parts, 'includes a private or reserved address');
        }
        if ($domain !== null) {
            foreach (['NS' => 'name servers', 'MX' => 'mail servers'] as $type => $label) {
                $records = $this->resolver->lookup($domain, $type);
                if ($records === null || $records === []) {
                    continue;
                }
                sort($records);
                $data[strtolower($type)] = $records;
                // "0 ." is a null MX (RFC 7505): the domain accepts no mail.
                if ($records === ['0 .']) {
                    $records = ['none (null MX)'];
                }
                $parts[] = "$label: " . implode(', ', $records);
            }
        }

        return new Result('dns', $status, Text::clean(implode('; ', $parts)), $data);
    }
}
