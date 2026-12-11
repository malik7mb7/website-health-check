<?php

declare(strict_types=1);

namespace HealthCheck\Checks;

use HealthCheck\Net\Blocked;
use HealthCheck\Net\CertSource;
use HealthCheck\Net\Guard;
use HealthCheck\Net\Url;
use HealthCheck\Result;
use HealthCheck\Text;

final class SslCheck
{
    public function __construct(
        private readonly Guard $guard,
        private readonly CertSource $certificates,
        private readonly int $warnDays = 14,
    ) {
    }

    public function run(Url $url, ?int $now = null): Result
    {
        $now ??= time();
        try {
            $ips = $this->guard->addresses($url->host);
        } catch (Blocked $e) {
            // A name that does not resolve is the HTTP check's news; it says nothing about the certificate.
            $status = $e->reason === Blocked::DNS || $e->reason === Blocked::LOOKUP ? Result::UNKNOWN : Result::FAIL;

            return new Result('ssl', $status, Text::clean($e->getMessage()));
        }
        $failure = 'TLS connection failed';
        $certificate = null;
        // A server may have an address this host cannot reach (often IPv6): try each one.
        foreach ($ips as $ip) {
            try {
                $certificate = $this->certificates->certificate($url->host, $ip, $url->port);
                break;
            } catch (\RuntimeException $e) {
                $failure = $e->getMessage();
            }
        }
        if ($certificate === null) {
            return new Result('ssl', Result::FAIL, Text::clean($failure));
        }

        $days = (int) floor(($certificate['expires'] - $now) / 86400);
        $date = gmdate('Y-m-d', $certificate['expires']);
        $data = ['expires' => $date, 'days' => $days, 'issuer' => Text::clean($certificate['issuer'], 100)];
        if ($certificate['expires'] <= $now) {
            return new Result('ssl', Result::FAIL, "certificate expired on $date", $data);
        }
        if ($certificate['error'] !== null) {
            return new Result('ssl', Result::FAIL, Text::clean('certificate problem: ' . $certificate['error']), $data);
        }
        $left = $days === 1 ? '1 day' : "$days days";

        return new Result(
            'ssl',
            $days < $this->warnDays ? Result::WARN : Result::OK,
            "certificate valid until $date ($left left)",
            $data
        );
    }
}
