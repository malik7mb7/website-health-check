<?php

declare(strict_types=1);

namespace HealthCheck\Net;

/**
 * Server-side request forgery protection. A host is only contacted when every
 * address it resolves to is a public one, and the connection is then pinned to
 * those addresses so a second DNS answer cannot move it elsewhere.
 */
final class Guard
{
    private const BLOCKED_V4 = [
        '0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16',
        '172.16.0.0/12', '192.0.0.0/24', '192.0.2.0/24', '192.88.99.0/24', '192.168.0.0/16',
        '198.18.0.0/15', '198.51.100.0/24', '203.0.113.0/24', '224.0.0.0/4', '240.0.0.0/4',
    ];
    /** For IPv6 only global unicast (2000::/3) is accepted, minus these. */
    private const BLOCKED_V6 = ['2001::/23', '2001:db8::/32', '2002::/16', '3fff::/20'];

    /** @var (callable(string): bool) */
    private $allow;

    /** @param (callable(string): bool)|null $allow replaced only by the tests, to reach a local server */
    public function __construct(private readonly Resolver $resolver, ?callable $allow = null)
    {
        $this->allow = $allow ?? self::isPublic(...);
    }

    /**
     * @return list<string> the addresses the connection may use
     * @throws Blocked
     */
    public function addresses(string $host): array
    {
        if (filter_var($host, FILTER_VALIDATE_IP)) {
            $ips = [$host];
        } else {
            $v4 = $this->resolver->lookup($host, 'A');
            $v6 = $this->resolver->lookup($host, 'AAAA');
            $ips = array_merge($v4 ?? [], $v6 ?? []);
            if ($ips === []) {
                throw $v4 === null || $v6 === null
                    ? new Blocked("DNS lookup for $host failed", Blocked::LOOKUP)
                    : new Blocked("$host has no A or AAAA record", Blocked::DNS);
            }
        }
        foreach ($ips as $ip) {
            if (!($this->allow)($ip)) {
                throw new Blocked("$host points to a private or reserved address ($ip), so it is not contacted", Blocked::UNSAFE);
            }
        }

        return $ips;
    }

    public static function isPublic(string $ip): bool
    {
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            return !self::inAny($ip, self::BLOCKED_V4);
        }
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
            return self::inAny($ip, ['2000::/3']) && !self::inAny($ip, self::BLOCKED_V6);
        }

        return false;
    }

    /** @param list<string> $ranges */
    private static function inAny(string $ip, array $ranges): bool
    {
        $address = (string) inet_pton($ip);
        foreach ($ranges as $range) {
            [$network, $bits] = explode('/', $range);
            $network = (string) inet_pton($network);
            if (strlen($network) !== strlen($address)) {
                continue;
            }
            $bytes = intdiv((int) $bits, 8);
            $rest = (int) $bits % 8;
            if (substr($address, 0, $bytes) !== substr($network, 0, $bytes)) {
                continue;
            }
            $mask = (0xFF << (8 - $rest)) & 0xFF;
            if ($rest === 0 || (ord($address[$bytes]) & $mask) === (ord($network[$bytes]) & $mask)) {
                return true;
            }
        }

        return false;
    }
}
