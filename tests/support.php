<?php

declare(strict_types=1);

use HealthCheck\Config;
use HealthCheck\Mailer;
use HealthCheck\Monitor;
use HealthCheck\Net\CertSource;
use HealthCheck\Net\Fetcher;
use HealthCheck\Net\Guard;
use HealthCheck\Net\Resolver;
use HealthCheck\Net\Response;
use HealthCheck\Net\Transport;
use HealthCheck\Net\Url;

final class Tests
{
    /** @var array<string, Closure> */
    public static array $all = [];
}

final class Skipped extends Exception
{
}

function test(string $name, Closure $body): void
{
    if (isset(Tests::$all[$name])) {
        throw new LogicException("two tests are named $name");
    }
    Tests::$all[$name] = $body;
}

function same(mixed $expected, mixed $actual, string $what = ''): void
{
    if ($expected !== $actual) {
        throw new Exception(trim("$what expected " . var_export($expected, true) . ', got ' . var_export($actual, true)));
    }
}

function ok(bool $condition, string $what = 'condition is false'): void
{
    if (!$condition) {
        throw new Exception($what);
    }
}

function has(string $needle, string $haystack): void
{
    ok(str_contains($haystack, $needle), "\"$needle\" not found in: $haystack");
}

function lacks(string $needle, string $haystack): void
{
    ok(!str_contains($haystack, $needle), "\"$needle\" should not be in: $haystack");
}

function url(string $text): Url
{
    return Url::parse($text) ?? throw new Exception("bad test URL $text");
}

/** A public address that is only ever given to fake transports. */
const PUBLIC_IP = '93.184.215.14';

final class FakeResolver implements Resolver
{
    /** @var list<string> */
    public array $asked = [];

    /**
     * @param array<string, list<string>|null> $records "TYPE name" => values, or null for a failed lookup
     * @param bool $anyHost give every unknown host a public A record
     */
    public function __construct(public array $records = [], private readonly bool $anyHost = false)
    {
    }

    public function lookup(string $name, string $type): ?array
    {
        $key = "$type $name";
        $this->asked[] = $key;
        if (array_key_exists($key, $this->records)) {
            return $this->records[$key];
        }

        return $this->anyHost && $type === 'A' ? [PUBLIC_IP] : [];
    }
}

final class FakeTransport implements Transport
{
    /** @var list<string> */
    public array $requests = [];
    /** @var list<list<string>> */
    public array $pinned = [];

    /** @param array<string, Response|array<mixed>> $pages "METHOD url" or "url" => [status, body, location, ms] */
    public function __construct(public array $pages = [])
    {
    }

    public function send(Url $url, array $ips, string $method): Response
    {
        $this->requests[] = "$method $url";
        $this->pinned[] = $ips;
        $page = $this->pages["$method $url"] ?? $this->pages[(string) $url] ?? [404];
        if ($page instanceof Response) {
            return $page;
        }
        [$status, $body, $location, $ms] = $page + [200, '', null, 10];

        return new Response($status, (string) $url, $method === 'HEAD' ? '' : $body, 'text/html', $location, $ms);
    }
}

final class FakeCerts implements CertSource
{
    public function __construct(public ?int $expires = null, public ?string $error = null)
    {
    }

    public function certificate(string $host, string $ip, int $port): array
    {
        if ($this->expires === null) {
            throw new RuntimeException($this->error ?? 'connection refused');
        }

        return ['expires' => $this->expires, 'issuer' => 'Test CA', 'error' => $this->error];
    }
}

final class FakeMailer implements Mailer
{
    /** @var list<array{to: string, from: ?string, subject: string, body: string}> */
    public array $sent = [];
    public bool $works = true;

    public function send(string $to, ?string $from, string $subject, string $body): bool
    {
        if ($this->works) {
            $this->sent[] = compact('to', 'from', 'subject', 'body');
        }

        return $this->works;
    }
}

function fetcher(FakeTransport $transport, ?FakeResolver $dns = null): Fetcher
{
    return new Fetcher(new Guard($dns ?? new FakeResolver([], true)), $transport);
}

function monitor(FakeResolver $dns, FakeTransport $transport, ?FakeCerts $certs = null): Monitor
{
    return new Monitor($dns, $transport, $certs ?? new FakeCerts(time() + 90 * 86400), new Guard($dns), linkDelayMs: 0);
}

/** @param array<string, mixed> $data */
function config(array $data = []): Config
{
    return Config::fromArray($data + ['sites' => [['name' => 'Shop', 'url' => 'https://shop.example/']], 'database' => ':memory:'], __DIR__);
}

function tempDir(): string
{
    $dir = sys_get_temp_dir() . '/hc-test-' . bin2hex(random_bytes(6));
    mkdir($dir, 0700, true);
    register_shutdown_function(static function () use ($dir): void {
        removeDir($dir);
    });

    return $dir;
}

function removeDir(string $dir): void
{
    foreach (is_dir($dir) ? array_diff(scandir($dir) ?: [], ['.', '..']) : [] as $entry) {
        $path = "$dir/$entry";
        is_dir($path) ? removeDir($path) : @unlink($path);
    }
    @rmdir($dir);
}

/**
 * Start a PHP process that serves on 127.0.0.1 and wait until the port answers.
 *
 * @param list<string> $arguments for the PHP binary; "{port}" is replaced
 * @param array<string, string> $env
 */
function serve(array $arguments, array $env = []): int
{
    $probe = stream_socket_server('tcp://127.0.0.1:0');
    $port = (int) substr((string) strrchr((string) stream_socket_get_name($probe, false), ':'), 1);
    fclose($probe);

    $arguments = array_map(static fn (string $a): string => str_replace('{port}', (string) $port, $a), $arguments);
    $null = PHP_OS_FAMILY === 'Windows' ? 'NUL' : '/dev/null';
    $log = tempnam(sys_get_temp_dir(), 'hc-log');
    $process = proc_open(
        // opcache would keep serving a config file that a test has just rewritten.
        [PHP_BINARY, '-d', 'opcache.enable=0', ...$arguments],
        [0 => ['file', $null, 'r'], 1 => ['file', $log, 'a'], 2 => ['file', $log, 'a']],
        $pipes,
        null,
        $env + getenv(),
        ['bypass_shell' => true]
    );
    register_shutdown_function(static function () use ($process, $log): void {
        if (proc_get_status($process)['running']) {
            proc_terminate($process);
        }
        proc_close($process);
        @unlink($log);
    });

    for ($i = 0; $i < 100; $i++) {
        // The TLS server prints "ready" instead: a probe would use up one of its connections.
        if (str_contains((string) file_get_contents($log), 'ready')) {
            return $port;
        }
        if (!in_array('-S', $arguments, true)) {
            usleep(50_000);
            continue;
        }
        $socket = @fsockopen('127.0.0.1', $port);
        if (is_resource($socket)) {
            fclose($socket);

            return $port;
        }
        usleep(50_000);
    }
    throw new Skipped('the local test server did not start: ' . file_get_contents($log));
}

/** The test server is on 127.0.0.1, which the real guard refuses: allow exactly that address. */
function localGuard(FakeResolver $dns): Guard
{
    return new Guard($dns, static fn (string $ip): bool => $ip === '127.0.0.1');
}
