<?php

declare(strict_types=1);

namespace HealthCheck\Checks;

use HealthCheck\Net\Resolver;
use HealthCheck\Result;
use HealthCheck\Text;

/** DMARC policy discovery and review, following RFC 9989 (which replaced RFC 7489). */
final class DmarcCheck
{
    private const POLICIES = ['none', 'quarantine', 'reject'];

    private bool $failed = false;

    public function __construct(private readonly Resolver $resolver)
    {
    }

    public function run(string $domain): Result
    {
        $this->failed = false;

        $own = $this->records($domain);
        // Several records are all discarded, and receivers go on to the parent domains.
        $found = $this->failed ? null : (count($own) === 1 ? [$domain, $own[0]] : $this->inherited($domain));
        if ($this->failed) {
            return new Result('dmarc', Result::UNKNOWN, "DNS lookup for the DMARC record of $domain failed");
        }
        $discarded = count($own) > 1 ? count($own) . " DMARC records on _dmarc.$domain are discarded by receivers; keep one" : null;
        if ($discarded !== null) {
            $parent = $found === null ? '' : " (the record on _dmarc.{$found[0]} applies instead)";

            return new Result('dmarc', $found === null ? Result::FAIL : Result::WARN, $discarded . $parent);
        }
        if ($found === null) {
            return new Result('dmarc', Result::FAIL, "no DMARC record on _dmarc.$domain or its parent domains");
        }

        [$at, $tags] = $found;
        $inherited = $at !== $domain;
        // A subdomain that inherits uses "sp" when the record has one.
        $tag = $inherited && isset($tags['sp']) ? 'sp' : 'p';
        $policy = strtolower($tags[$tag] ?? 'none');
        $reports = preg_match('/(^|,)\s*mailto:[^@\s,]+@[^@\s,]+/i', $tags['rua'] ?? '') === 1;
        $valid = in_array(strtolower($tags['p'] ?? ''), self::POLICIES, true);
        foreach (['sp', 'np'] as $optional) {
            $valid = $valid && (!isset($tags[$optional]) || in_array(strtolower($tags[$optional]), self::POLICIES, true));
        }
        // RFC 9989 section 4.10.1
        if (!$valid && !$reports) {
            return new Result('dmarc', Result::FAIL, "the record on _dmarc.$at has no valid \"p\" policy and no \"rua\" address, so receivers ignore it");
        }
        if (!$valid) {
            $policy = 'none';
        }

        $where = $inherited ? " (from _dmarc.$at)" : '';
        $data = ['domain' => $at, 'policy' => $policy, 'reports' => $reports];
        $notes = [];
        if (!$reports) {
            $notes[] = 'no "rua" address, so you receive no reports';
        }
        if (isset($tags['pct'])) {
            $notes[] = '"pct" is no longer used (RFC 9989)';
        }
        $tail = $notes === [] ? '' : '; ' . implode('; ', $notes);

        if (!$valid) {
            return new Result('dmarc', Result::WARN, "invalid or missing policy tag, treated as p=none$where$tail", $data);
        }
        if ($policy === 'none') {
            return new Result('dmarc', Result::WARN, Text::clean("$tag=none$where only monitors; failing mail is not stopped$tail"), $data);
        }
        if (strtolower($tags['t'] ?? 'n') === 'y') {
            return new Result('dmarc', Result::WARN, Text::clean("$tag=$policy$where is in testing mode (t=y)$tail"), $data);
        }

        return new Result('dmarc', Result::OK, Text::clean("$tag=$policy$where$tail"), $data);
    }

    /** @return list<array<string, string>> the DMARC records at _dmarc.$domain */
    private function records(string $domain): array
    {
        $txt = $this->resolver->lookup("_dmarc.$domain", 'TXT');
        if ($txt === null) {
            $this->failed = true;

            return [];
        }
        $records = [];
        foreach ($txt as $text) {
            // "v=DMARC1" must be the first tag and its value is case sensitive.
            if (preg_match('/^\s*v\s*=\s*DMARC1\s*(;|$)/', $text) && ($tags = Tags::parse($text)) !== null) {
                $records[] = $tags;
            }
        }

        return $records;
    }

    /**
     * The DNS tree walk of RFC 9989 section 4.10, then the choice of Organizational Domain.
     *
     * @return array{0: string, 1: array<string, string>}|null
     */
    private function inherited(string $domain): ?array
    {
        $labels = explode('.', $domain);
        // Long names jump straight to seven labels, which keeps the walk to eight queries.
        $labels = array_slice($labels, count($labels) >= 8 ? -7 : 1);
        $found = [];
        while ($labels !== []) {
            $name = implode('.', $labels);
            $records = $this->records($name);
            if ($this->failed) {
                return null;
            }
            // Several records at one name are all discarded.
            if (count($records) === 1) {
                $found[$name] = $records[0];
                $psd = strtolower($records[0]['psd'] ?? 'u');
                if ($psd === 'n') {
                    return [$name, $records[0]];
                }
                if ($psd === 'y') {
                    // The Organizational Domain is one label below this public suffix.
                    $organization = implode('.', array_slice(explode('.', $domain), -(count($labels) + 1)));

                    return isset($found[$organization]) ? [$organization, $found[$organization]] : [$name, $records[0]];
                }
            }
            array_shift($labels);
        }
        if ($found === []) {
            return null;
        }
        $shortest = (string) array_key_last($found);

        return [$shortest, $found[$shortest]];
    }
}
