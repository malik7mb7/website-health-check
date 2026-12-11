<?php

declare(strict_types=1);

namespace HealthCheck;

/** The command line: one-off checks, the cron run and a test email. */
final class Cli
{
    private const HELP = <<<'TEXT'
Usage: php bin/healthcheck <command> [options]

  check <url or domain>   check one site now; nothing is stored or sent
      --dkim=SELECTOR       also check this DKIM selector (can be repeated)
      --email-domain=NAME   domain for the SPF, DKIM and DMARC checks
      --no-email            skip the SPF, DKIM and DMARC checks
      --no-links            skip the broken link check
      --json                print JSON

  run                     check every site in config.php, store and alert (for cron)
      --config=FILE         default: config.php next to the bin folder, or HEALTHCHECK_CONFIG
      --force-links         check links now, even if they are not due
      --verbose             print every result (a plain run prints nothing)

  test-email              send a test message to the alert address
  --help, --version       also after a command

Exit codes: 0 success, 2 usage or configuration error, and 1 when:
  check       a check failed
  run         an alert email could not be sent, or the lock file cannot be written
              (failing sites are reported by email, not here)
  test-email  the message was not sent

TEXT;

    /** @var (callable(?Config): Monitor) */
    private $monitor;

    /** @var (callable(string): void) */
    private $out;

    /** @var (callable(string): void) */
    private $err;

    public function __construct(
        private readonly string $directory,
        ?callable $out = null,
        ?callable $err = null,
        ?callable $monitor = null,
        private readonly Mailer $mailer = new PhpMailFunction(),
    ) {
        $this->out = $out ?? static function (string $text): void {
            file_put_contents('php://stdout', $text);
        };
        $this->err = $err ?? static function (string $text): void {
            file_put_contents('php://stderr', $text);
        };
        $this->monitor = $monitor ?? Monitor::create(...);
    }

    /** @param list<string> $arguments without the script name */
    public function main(array $arguments): int
    {
        $command = array_shift($arguments);
        if ($command === null || in_array($command, ['help', '--help', '-h'], true) || in_array('--help', $arguments, true)) {
            ($this->out)(self::HELP);

            return $command === null ? 2 : 0;
        }
        if ($command === '--version' || in_array('--version', $arguments, true)) {
            ($this->out)(VERSION . "\n");

            return 0;
        }
        try {
            return match ($command) {
                'check' => $this->check($arguments),
                'run' => $this->cron($arguments),
                'test-email' => $this->testEmail($arguments),
                default => throw new ConfigError("unknown command: $command"),
            };
        } catch (ConfigError $e) {
            ($this->err)('Error: ' . $e->getMessage() . "\nTry: php bin/healthcheck --help\n");

            return 2;
        } catch (\Throwable $e) {
            ($this->err)('Error: ' . $e->getMessage() . "\n");

            return 1;
        }
    }

    /** @param list<string> $arguments */
    private function check(array $arguments): int
    {
        [$options, $values] = self::parse($arguments, ['dkim', 'email-domain'], ['no-email', 'no-links', 'json']);
        if (count($values) !== 1) {
            throw new ConfigError('give one URL or domain to check');
        }
        $site = Site::fromArray([
            'url' => $values[0],
            'email_domain' => $options['email-domain'][0] ?? '',
            'dkim_selectors' => $options['dkim'] ?? [],
            'email_checks' => !isset($options['no-email']),
            'check_links' => !isset($options['no-links']),
        ]);
        $results = ($this->monitor)(null)->check($site);

        if (isset($options['json'])) {
            $report = ['url' => (string) $site->url, 'checks' => array_map(static fn (Result $r): array => $r->toArray(), $results)];
            ($this->out)(json_encode($report, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE) . "\n");
        } else {
            ($this->out)($site->url . "\n");
            foreach ($results as $result) {
                ($this->out)(sprintf("  %-7s %-6s %s\n", strtoupper($result->status), $result->check, $result->message));
                foreach ($result->data['broken'] ?? [] as $broken) {
                    ($this->out)(sprintf("                 %s (%s) on %s\n", $broken['url'], $broken['status'] ?: $broken['error'], $broken['page']));
                }
            }
        }

        return array_filter($results, static fn (Result $r): bool => $r->status === Result::FAIL) === [] ? 0 : 1;
    }

    /** @param list<string> $arguments */
    private function cron(array $arguments): int
    {
        [$options, $values] = self::parse($arguments, ['config'], ['force-links', 'verbose']);
        if ($values !== []) {
            throw new ConfigError("unexpected argument: {$values[0]}");
        }
        $config = $this->config($options);
        $store = Store::open($config->database);

        // A slow run must not overlap the next one.
        $lockFile = $config->database . '.lock';
        $lock = $config->database === ':memory:' ? null : @fopen($lockFile, 'c');
        if ($lock === false) {
            ($this->err)("Cannot write the lock file $lockFile. Check that its folder exists and is writable.\n");

            return 1;
        }
        if ($lock !== null && !flock($lock, LOCK_EX | LOCK_NB)) {
            ($this->err)("Another run is still working; this one does nothing.\n");

            return 0;
        }

        $log = isset($options['verbose']) ? fn (string $line) => ($this->out)($line . "\n") : null;
        $runner = new Runner($config, ($this->monitor)($config), $store, $this->mailer, $log);
        if (!$runner->run(isset($options['force-links']))) {
            ($this->err)("The alert email could not be sent. It will be tried again on the next run.\n");

            return 1;
        }

        return 0;
    }

    /** @param list<string> $arguments */
    private function testEmail(array $arguments): int
    {
        [$options, $values] = self::parse($arguments, ['config'], []);
        if ($values !== []) {
            throw new ConfigError("unexpected argument: {$values[0]}");
        }
        $config = $this->config($options);
        if ($config->alertTo === null) {
            throw new ConfigError('set alerts "to" in config.php first');
        }
        $sent = $this->mailer->send(
            $config->alertTo,
            $config->alertFrom,
            '[health-check] test message',
            "Alerts from website-health-check will arrive like this one.\n"
        );
        ($this->out)($sent ? "Sent. Check the inbox and the spam folder.\n" : "PHP could not send the message.\n");

        return $sent ? 0 : 1;
    }

    /** @param array<string, list<string>> $options */
    private function config(array $options): Config
    {
        $file = $options['config'][0] ?? (getenv('HEALTHCHECK_CONFIG') ?: $this->directory . '/config.php');

        return Config::load($file);
    }

    /**
     * @param list<string> $arguments
     * @param list<string> $withValue options written as --name=value
     * @param list<string> $flags
     * @return array{0: array<string, list<string>>, 1: list<string>}
     */
    private static function parse(array $arguments, array $withValue, array $flags): array
    {
        $options = [];
        $values = [];
        foreach ($arguments as $argument) {
            if (!str_starts_with($argument, '-')) {
                $values[] = $argument;
                continue;
            }
            [$name, $value] = array_pad(explode('=', $argument, 2), 2, null);
            $name = substr($name, 2);
            if (str_starts_with($argument, '--') && in_array($name, $withValue, true) && $value !== null && $value !== '') {
                $options[$name][] = $value;
            } elseif (str_starts_with($argument, '--') && in_array($name, $flags, true) && $value === null) {
                $options[$name][] = '';
            } else {
                $hint = in_array($name, $withValue, true) ? " (write --$name=value)" : '';
                throw new ConfigError("unknown option: $argument$hint");
            }
        }

        return [$options, $values];
    }
}
