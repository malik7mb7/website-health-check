<?php

declare(strict_types=1);

namespace HealthCheck;

/** The cron job: check every site, store the results, send one email about what changed. */
final class Runner
{
    /** @var (callable(string): void) */
    private $log;

    public function __construct(
        private readonly Config $config,
        private readonly Monitor $monitor,
        private readonly Store $store,
        private readonly Mailer $mailer,
        ?callable $log = null,
    ) {
        $this->log = $log ?? static function (string $line): void {
        };
    }

    /**
     * @return bool false when an alert email was due and could not be sent
     */
    public function run(bool $forceLinks = false, ?int $now = null): bool
    {
        $now ??= time();
        $changes = [];
        $checks = [];
        foreach ($this->config->sites as $site) {
            $checks[$site->name] = Monitor::checkNames($site);
            $results = $this->monitor->check($site, $forceLinks || $this->linksDue($site, $now));
            foreach ($results as $result) {
                ($this->log)(sprintf('%s  %-7s %-6s %s', $site->name, strtoupper($result->status), $result->check, $result->message));
                if ($result->check === 'http' && $result->status !== Result::UNKNOWN) {
                    $up = $result->status === Result::OK || $result->status === Result::WARN;
                    $this->store->addSample($site->name, $now, $up, (int) ($result->data['ms'] ?? 0));
                }
                // Links run once a day, so waiting for a second look would delay the news by a day.
                $confirm = $result->check === 'links' ? 1 : $this->config->confirmAfter;
                $next = AlertState::next($this->store->state($site->name, $result->check), $result->status, $confirm);
                $this->store->saveState($site->name, $result, $now, $next['alerted'], $next['pending'], $next['count']);
                if ($next['change'] !== null) {
                    $changes[] = ['site' => $site->name, 'url' => (string) $site->url, 'result' => $result] + $next['change'];
                }
            }
            // Mail that failed earlier is retried even when a check is not due in this run.
            foreach (array_diff($checks[$site->name], array_column($results, 'check')) as $name) {
                $state = $this->store->state($site->name, $name);
                if ($state !== null && $state['pending'] !== null) {
                    $result = new Result($name, $state['pending'], $state['message']);
                    $change = ['from' => $state['alerted'] ?? Result::OK, 'to' => $state['pending']];
                    $changes[] = ['site' => $site->name, 'url' => (string) $site->url, 'result' => $result] + $change;
                }
            }
        }
        $this->store->prune($checks, $now - $this->config->limit('history_days') * 86400);
        $this->store->setLastRun($now);

        return $this->report($changes);
    }

    private function linksDue(Site $site, int $now): bool
    {
        $state = $this->store->state($site->name, 'links');

        return $state === null
            || $state['status'] === Result::UNKNOWN
            // A minute of slack, so "every 24 hours" does not drift later each day.
            || $now - $state['checked_at'] >= $this->config->limit('links_every_hours') * 3600 - 60;
    }

    /** @param list<array{site: string, url: string, result: Result, from: string, to: string}> $changes */
    private function report(array $changes): bool
    {
        if ($changes === []) {
            return true;
        }
        if ($this->config->alertTo !== null) {
            $first = $changes[0];
            $subject = count($changes) === 1
                ? sprintf('[health-check] %s: %s is %s', $first['site'], $first['result']->check, strtoupper($first['to']))
                : sprintf('[health-check] %d changes', count($changes));
            if (!$this->mailer->send($this->config->alertTo, $this->config->alertFrom, $subject, self::body($changes))) {
                return false; // keep them pending: the next run tries again
            }
        }
        foreach ($changes as $change) {
            $this->store->markAlerted($change['site'], $change['result']->check, $change['to']);
        }

        return true;
    }

    /** @param list<array{site: string, url: string, result: Result, from: string, to: string}> $changes */
    private static function body(array $changes): string
    {
        $lines = ['The status of the following checks changed:', ''];
        foreach ($changes as $change) {
            $lines[] = sprintf('%s (%s)', $change['site'], $change['url']);
            $lines[] = sprintf('  %s: %s -> %s', $change['result']->check, strtoupper($change['from']), strtoupper($change['to']));
            $lines[] = '  ' . $change['result']->message;
            $lines[] = '';
        }
        $lines[] = '-- ';
        $lines[] = 'website-health-check ' . VERSION;

        return implode("\n", $lines) . "\n";
    }
}
