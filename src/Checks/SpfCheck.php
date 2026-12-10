<?php

declare(strict_types=1);

namespace HealthCheck\Checks;

use HealthCheck\Net\Resolver;
use HealthCheck\Result;
use HealthCheck\Text;

/** Static analysis of a domain's SPF record (RFC 7208). */
final class SpfCheck
{
    /** RFC 7208 section 4.6.4 */
    private const MAX_LOOKUPS = 10;

    private int $lookups = 0;
    private int $queries = 0;
    /** @var list<string> */
    private array $errors = [];
    /** @var list<string> */
    private array $warnings = [];
    private bool $unknown = false;

    public function __construct(private readonly Resolver $resolver)
    {
    }

    public function run(string $domain): Result
    {
        $this->lookups = $this->queries = 0;
        $this->errors = $this->warnings = [];
        $this->unknown = false;

        $records = $this->records($domain);
        if ($records === null) {
            return new Result('spf', Result::UNKNOWN, "DNS lookup for $domain failed");
        }
        if ($records === []) {
            return new Result('spf', Result::FAIL, "no SPF record on $domain");
        }
        if (count($records) > 1) {
            return new Result('spf', Result::FAIL, count($records) . " SPF records on $domain; there must be exactly one");
        }
        $record = $records[0];
        $this->walk($record, [$domain], true, true);
        $data = ['record' => Text::clean($record, 500), 'lookups' => $this->lookups];

        if ($this->lookups > self::MAX_LOOKUPS) {
            $this->errors[] = "needs {$this->lookups} DNS lookups; the limit is " . self::MAX_LOOKUPS;
        }
        if ($this->errors !== []) {
            return new Result('spf', Result::FAIL, Text::clean(implode('; ', array_unique($this->errors))), $data);
        }
        if ($this->unknown) {
            return new Result('spf', Result::UNKNOWN, 'a DNS lookup inside the record failed', $data);
        }
        if ($this->warnings !== []) {
            return new Result('spf', Result::WARN, Text::clean(implode('; ', array_unique($this->warnings))), $data);
        }
        $count = " ({$this->lookups} of " . self::MAX_LOOKUPS . ' DNS lookups)';

        return new Result('spf', Result::OK, Text::clean($record) . $count, $data);
    }

    /** @return list<string>|null */
    private function records(string $domain): ?array
    {
        $txt = $this->resolver->lookup($domain, 'TXT');

        return $txt === null ? null : array_values(array_filter(
            $txt,
            static fn (string $t): bool => preg_match('/^v=spf1( |$)/i', $t) === 1
        ));
    }

    /**
     * @param list<string> $path domains being evaluated, to catch loops
     * @param bool $top true for the domain's own record and its redirect: only there does "all" set the policy
     * @param bool $passes true while a match in this record lets the sender pass
     */
    private function walk(string $record, array $path, bool $top, bool $passes): void
    {
        $redirect = null;
        $all = null;
        foreach (array_slice(preg_split('/ +/', trim($record)) ?: [], 1) as $term) {
            if (preg_match('/^([a-z][a-z0-9_.\-]*)=(.*)$/i', $term, $m)) {
                if (strtolower($m[1]) === 'redirect') {
                    if ($redirect !== null) {
                        $this->errors[] = 'more than one redirect';
                    }
                    $redirect = $m[2];
                }
                continue; // exp and unknown modifiers do not change the result
            }
            if (!preg_match('~^([+\-?\~]?)(all|include|a|mx|ptr|ip4|ip6|exists)([:/].*)?$~i', $term, $m)) {
                $this->errors[] = "invalid term \"$term\"";
                continue;
            }
            $name = strtolower($m[2]);
            $allows = $passes && ($m[1] === '' || $m[1] === '+');
            $argument = $m[3] ?? '';
            if ($all !== null) {
                continue; // terms after "all" are never evaluated
            }
            if ($name === 'all') {
                $all = $m[1] === '' ? '+' : $m[1];
                if (!$top && $allows) {
                    $this->errors[] = 'an included record has "+all", which allows any server to send mail';
                }
            } elseif ($name === 'ip4' || $name === 'ip6') {
                if (!self::validNetwork($name, substr($argument, 1))) {
                    $this->errors[] = "invalid address in \"$term\"";
                } elseif ($allows && str_ends_with($argument, '/0')) {
                    $this->errors[] = "\"$term\" allows every address to send mail";
                }
            } else {
                $this->lookups++;
                if ($name === 'ptr') {
                    $this->warnings[] = 'uses "ptr", which RFC 7208 says not to use';
                }
                if ($name === 'include') {
                    $this->follow(substr($argument, 1), $path, false, $allows, 'include');
                }
            }
        }

        // "redirect" is ignored when the record has an "all" term.
        if ($all === null && $redirect !== null) {
            $this->lookups++;
            $this->follow($redirect, $path, $top, $passes, 'redirect');

            return;
        }
        if (!$top) {
            return;
        }
        if ($all === '+') {
            $this->errors[] = '"+all" allows any server to send mail for this domain';
        } elseif ($all === '?') {
            $this->warnings[] = '"?all" gives no protection; use "~all" or "-all"';
        } elseif ($all === null) {
            $this->warnings[] = 'no "all" at the end, so other senders are neutral; add "~all" or "-all"';
        }
    }

    /** @param list<string> $path */
    private function follow(string $target, array $path, bool $top, bool $passes, string $kind): void
    {
        $target = strtolower(rtrim($target, '.'));
        if ($target === '') {
            $this->errors[] = "$kind without a domain";

            return;
        }
        if (str_contains($target, '%')) {
            return; // macros depend on the message being checked
        }
        if (in_array($target, $path, true)) {
            $this->errors[] = "$kind loop at $target";

            return;
        }
        // A record far over the limit is already reported; stop before it costs more queries.
        if (++$this->queries > self::MAX_LOOKUPS * 2) {
            return;
        }
        $records = $this->records($target);
        if ($records === null) {
            $this->unknown = true;

            return;
        }
        if (count($records) !== 1) {
            $this->errors[] = "$kind:$target has " . ($records === [] ? 'no SPF record' : 'more than one SPF record');

            return;
        }
        $this->walk($records[0], [...$path, $target], $top, $passes);
    }

    private static function validNetwork(string $kind, string $value): bool
    {
        [$ip, $bits] = array_pad(explode('/', $value, 2), 2, null);
        $flag = $kind === 'ip4' ? FILTER_FLAG_IPV4 : FILTER_FLAG_IPV6;
        $max = $kind === 'ip4' ? 32 : 128;

        return filter_var($ip, FILTER_VALIDATE_IP, $flag) !== false
            && ($bits === null || (ctype_digit($bits) && (int) $bits <= $max));
    }
}
