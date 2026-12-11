<?php

declare(strict_types=1);

use HealthCheck\AlertState;
use HealthCheck\Cli;
use HealthCheck\Config;
use HealthCheck\ConfigError;
use HealthCheck\Monitor;
use HealthCheck\PhpMailFunction;
use HealthCheck\Result;
use HealthCheck\Runner;
use HealthCheck\Site;
use HealthCheck\StatusPage;
use HealthCheck\Store;

test('site: defaults', function (): void {
    $site = Site::fromArray(['url' => 'www.shop.example']);
    same('https://www.shop.example/', (string) $site->url);
    same('www.shop.example', $site->name);
    same('shop.example', $site->emailDomain);
    same(['http', 'dns', 'ssl', 'spf', 'dmarc', 'links'], Monitor::checkNames($site));
    $ip = Site::fromArray(['url' => 'http://93.184.215.14/']);
    same(['http', 'dns', 'links'], Monitor::checkNames($ip));
});

test('config: mistakes are errors', function (): void {
    $bad = [
        ['sites' => []],
        ['sites' => [['url' => 'ftp://shop.example/']]],
        ['sites' => [['url' => 'shop.example', 'dkim_selector' => ['x']]]],
        ['sites' => [['url' => 'shop.example', 'dkim_selectors' => ['a b']]]],
        ['sites' => [['url' => 'shop.example', 'check_links' => 'no']]],
        ['sites' => ['shop.example', 'http://shop.example/']],
        ['max_page' => 3],
        ['max_pages' => 0],
        ['alerts' => ['to' => "a@shop.example\r\nBcc: b@evil.example"]],
        ['alerts' => ['from' => 'nobody']],
        ['status_page' => ['password' => 'x']],
        ['status_page' => ['show_details' => 'false']],
        ['ca_file' => '/no/such/file'],
        ['user_agent' => "a\r\nX-Evil: 1"],
    ];
    foreach ($bad as $i => $data) {
        try {
            config($data);
        } catch (ConfigError) {
            continue;
        }
        throw new Exception("accepted bad config number $i");
    }
});

test('config: the example file is valid', function (): void {
    $config = Config::load(__DIR__ . '/../config.example.php');
    same(1, count($config->sites));
    same(null, $config->alertTo);
    same(false, $config->statusDetails);
    has('website-health-check/', $config->userAgent);
});

test('alerts: a change must repeat before it is reported', function (): void {
    $state = AlertState::next(null, Result::OK, 2);
    same(['alerted' => 'ok', 'pending' => null, 'count' => 0, 'change' => null], $state);

    $row = ['alerted' => 'ok', 'pending' => 'fail', 'pending_count' => 1];
    same(['from' => 'ok', 'to' => 'fail'], AlertState::next($row, Result::FAIL, 2)['change']);
    // Back to normal before the second look: nothing to say.
    same(0, AlertState::next($row, Result::OK, 2)['count']);
    // "unknown" neither counts nor resets.
    same(1, AlertState::next($row, Result::UNKNOWN, 2)['count']);
    // Any status other than the reported one counts, and the latest is reported.
    same(['from' => 'ok', 'to' => 'warn'], AlertState::next($row, Result::WARN, 2)['change']);
});

test('alerts: a site that is already failing at the first run is reported', function (): void {
    $first = AlertState::next(null, Result::FAIL, 2);
    same(null, $first['change']);
    $row = ['alerted' => $first['alerted'], 'pending' => $first['pending'], 'pending_count' => $first['count']];
    same(['from' => 'ok', 'to' => 'fail'], AlertState::next($row, Result::FAIL, 2)['change']);
});

/** @return array{0: Runner, 1: FakeTransport, 2: FakeMailer, 3: Store, 4: HealthCheck\Config} */
function world(array $configData = []): array
{
    $config = config($configData + ['alerts' => ['to' => 'owner@shop.example', 'from' => 'monitor@shop.example']]);
    $dns = new FakeResolver([
        'A shop.example' => [PUBLIC_IP],
        'TXT shop.example' => ['v=spf1 -all'],
        'TXT _dmarc.shop.example' => ['v=DMARC1; p=reject'],
    ]);
    $transport = new FakeTransport([
        'https://shop.example/' => [200, '<a href="/a">a</a>'],
        'https://shop.example/a' => [200],
    ]);
    $mailer = new FakeMailer();
    $store = Store::open(':memory:');

    return [new Runner($config, monitor($dns, $transport), $store, $mailer), $transport, $mailer, $store, $config];
}

test('runner: one email when a site goes down, one when it comes back', function (): void {
    [$runner, $transport, $mailer, $store] = world();
    $start = time();
    ok($runner->run(now: $start));
    ok($runner->run(now: $start + 300));
    same([], $mailer->sent, 'all good, no mail');

    $transport->pages['https://shop.example/'] = [500];
    $runner->run(now: $start + 600);
    same(0, count($mailer->sent), 'first failure waits');
    $runner->run(now: $start + 900);
    same(1, count($mailer->sent));
    same('owner@shop.example', $mailer->sent[0]['to']);
    same('[health-check] Shop: http is FAIL', $mailer->sent[0]['subject']);
    has('http: OK -> FAIL', $mailer->sent[0]['body']);
    $runner->run(now: $start + 1200);
    same(1, count($mailer->sent), 'not repeated');

    $transport->pages['https://shop.example/'] = [200, ''];
    $runner->run(now: $start + 1500);
    $runner->run(now: $start + 1800);
    same(2, count($mailer->sent));
    has('http: FAIL -> OK', $mailer->sent[1]['body']);
    same(57.1429, round((float) $store->uptime('Shop', $start), 4));
});

test('runner: a mail failure is retried on the next run', function (): void {
    [$runner, $transport, $mailer] = world(['alerts' => ['to' => 'owner@shop.example', 'confirm_after' => 1]]);
    $transport->pages['https://shop.example/'] = [500];
    $mailer->works = false;
    same(false, $runner->run());
    $mailer->works = true;
    same(true, $runner->run());
    same(1, count($mailer->sent));
    $runner->run();
    same(1, count($mailer->sent));
});

test('runner: no address, no mail, no error', function (): void {
    [$runner, $transport, $mailer] = world(['alerts' => ['confirm_after' => 1]]);
    $transport->pages['https://shop.example/'] = [500];
    same(true, $runner->run());
    same([], $mailer->sent);
});

test('runner: links are checked once a day', function (): void {
    [$runner, $transport] = world();
    $count = static fn (): int => count(array_keys($transport->requests, 'HEAD https://shop.example/a', true));
    $start = time();
    $runner->run(now: $start);
    same(1, count(array_keys($transport->requests, 'GET https://shop.example/a', true)) + $count());
    $before = count($transport->requests);
    $runner->run(now: $start + 3600);
    same($before + 1, count($transport->requests), 'only the HTTP check');
    $runner->run(now: $start + 86400);
    ok(count($transport->requests) > $before + 2, 'links again after a day');
    $before = count($transport->requests);
    $runner->run(forceLinks: true, now: $start + 86400 + 60);
    ok(count($transport->requests) > $before + 1, 'forced');
});

test('runner: forgets removed sites and old samples', function (): void {
    [$runner, , , $store] = world();
    $start = time();
    $store->addSample('Old site', $start, true, 1);
    $store->saveState('Old site', new Result('http', Result::OK, ''), $start, 'ok', null, 0);
    $store->saveState('Shop', new Result('dkim:gone', Result::FAIL, ''), $start, null, null, 0);
    $store->addSample('Shop', $start - 91 * 86400, false, 1);
    $runner->run(now: $start);
    same(null, $store->uptime('Old site', 0));
    same([], $store->checks('Old site'));
    same(null, $store->state('Shop', 'dkim:gone'));
    same(100.0, $store->uptime('Shop', 0));
});

test('runner: a check that crashes does not stop the run', function (): void {
    $config = config();
    $broken = new class () implements HealthCheck\Net\CertSource {
        public function certificate(string $host, string $ip, int $port): array
        {
            throw new TypeError('boom');
        }
    };
    $dns = new FakeResolver([], true);
    $store = Store::open(':memory:');
    $monitor = new Monitor($dns, new FakeTransport(), $broken, new HealthCheck\Net\Guard($dns), linkDelayMs: 0);
    (new Runner($config, $monitor, $store, new FakeMailer()))->run();
    same('unknown', $store->state('Shop', 'ssl')['status'] ?? null);
    same('fail', $store->state('Shop', 'dmarc')['status'] ?? null);
});

test('status page: shows state, hides details by default', function (): void {
    [$runner, , , $store, $config] = world();
    $now = time();
    $runner->run(now: $now);
    $html = StatusPage::render($config, $store, $now);
    has('<bdi>Shop</bdi> <span class="badge ok">Up</span>', $html);
    has('24 hours: 100%', $html);
    has('DMARC', $html);
    foreach (['owner@shop.example', 'monitor@shop.example', 'p=reject', 'v=spf1', PUBLIC_IP, 'https://shop.example', 'results are old'] as $secret) {
        lacks($secret, $html);
    }
    same(30, substr_count($html, '<span class="ok" title=') + substr_count($html, '<span class="none" title='));
    has('results are old', StatusPage::render($config, $store, $now + 3600));
});

test('status page: details are opt-in and escaped', function (): void {
    $config = config(['sites' => [['name' => '<script>x</script>', 'url' => 'shop.example']], 'status_page' => ['show_details' => true, 'title' => 'A & "B"']]);
    $store = Store::open(':memory:');
    $store->saveState('<script>x</script>', new Result('dkim:s1', Result::FAIL, '<img src=x onerror=alert(1)>'), 1, null, null, 0);
    $store->setLastRun(1);
    $html = StatusPage::render($config, $store, 2);
    lacks('<script>', $html);
    lacks('<img', $html);
    has('&lt;img src=x onerror=alert(1)&gt;', $html);
    has('A &amp; &quot;B&quot;', $html);
    has('DKIM:S1', $html);
    $hidden = StatusPage::render(config(['sites' => [['name' => '<script>x</script>', 'url' => 'shop.example']]]), $store, 2);
    lacks('S1', $hidden);
    lacks('onerror', $hidden);
});

test('status page: without any run', function (): void {
    has('No results yet', StatusPage::render(config(), null));
});

test('status page: an outage never rounds up to 100%', function (): void {
    $store = Store::open(':memory:');
    $now = time();
    for ($i = 0; $i < 30000; $i++) {
        if ($i === 0) {
            $store->addSample('Shop', $now, false, 1);
            continue;
        }
        if ($i > 20000) {
            break;
        }
        $store->addSample('Shop', $now, true, 1);
    }
    $store->setLastRun($now);
    has('24 hours: 99.99%', StatusPage::render(config(), $store, $now));
});

test('mail: non-ASCII subjects are encoded and one line', function (): void {
    same('plain subject', PhpMailFunction::encodeHeader('plain subject'));
    same('a Bcc: x', PhpMailFunction::encodeHeader("a\r\nBcc: x"));
    $encoded = PhpMailFunction::encodeHeader('متجر الأردن الإلكتروني: http is FAIL');
    ok(!preg_match('/[^\x20-\x7E\r\n]/', $encoded), 'ASCII only');
    $decoded = '';
    foreach (explode("\r\n ", $encoded) as $word) {
        ok(strlen($word) <= 75, 'encoded word too long');
        $decoded .= base64_decode(substr($word, 10, -2));
    }
    same('متجر الأردن الإلكتروني: http is FAIL', $decoded);
});

/**
 * @param list<string> $arguments
 * @return array{0: int, 1: string, 2: string}
 */
function cli(array $arguments, ?FakeTransport $transport = null, ?FakeMailer $mailer = null, string $directory = __DIR__): array
{
    $out = $err = '';
    $dns = new FakeResolver(['A shop.example' => [PUBLIC_IP], 'TXT shop.example' => ['v=spf1 -all']]);
    $cli = new Cli(
        $directory,
        function (string $text) use (&$out): void {
            $out .= $text;
        },
        function (string $text) use (&$err): void {
            $err .= $text;
        },
        static fn (): Monitor => monitor($dns, $transport ?? new FakeTransport(['https://shop.example/' => [200]])),
        $mailer ?? new FakeMailer(),
    );

    return [$cli->main($arguments), $out, $err];
}

test('cli: help, version and mistakes', function (): void {
    same(0, cli(['--help'])[0]);
    same(2, cli([])[0]);
    same("0.1.0\n", cli(['--version'])[1]);
    foreach ([['nope'], ['check'], ['check', 'a.example', 'b.example'], ['check', 'localhost'], ['check', 'shop.example', '--dkim'], ['run', '--bad'], ['check', 'shop.example', '--json=1']] as $arguments) {
        same(2, cli($arguments)[0], implode(' ', $arguments) . ':');
    }
    has('--dkim=value', cli(['check', 'shop.example', '--dkim', 's1'])[2]);
});

test('cli: check prints results and the exit code says if one failed', function (): void {
    [$code, $out] = cli(['check', 'shop.example', '--no-email', '--no-links']);
    same(0, $code, $out);
    has('OK      http   HTTP 200', $out);
    lacks('spf', $out);
    [$code, $out] = cli(['check', 'shop.example', '--dkim=s1']);
    same(1, $code);
    has('FAIL    dkim:s1', $out);
});

test('cli: check --json', function (): void {
    [, $out] = cli(['check', 'shop.example', '--json']);
    $report = json_decode($out, true, flags: JSON_THROW_ON_ERROR);
    same('https://shop.example/', $report['url']);
    same(['http', 'dns', 'ssl', 'spf', 'dmarc', 'links'], array_column($report['checks'], 'check'));
});

test('cli: run is quiet, stores results and respects the lock', function (): void {
    $dir = tempDir();
    file_put_contents("$dir/config.php", "<?php return ['sites' => ['shop.example'], 'alerts' => ['to' => 'o@shop.example', 'confirm_after' => 1]];");
    $mailer = new FakeMailer();
    [$code, $out, $err] = cli(['run'], mailer: $mailer, directory: $dir);
    same([0, '', ''], [$code, $out, $err]);
    ok(is_file("$dir/data/health.sqlite"), 'no database');
    same(1, count($mailer->sent));

    $lock = fopen("$dir/data/health.sqlite.lock", 'c');
    flock($lock, LOCK_EX);
    has('Another run', cli(['run'], directory: $dir)[2]);
    flock($lock, LOCK_UN);
    fclose($lock);
    has('shop.example  OK', cli(['run', '--verbose', "--config=$dir/config.php"])[1]);
});

test('cli: run without a config file explains what to do', function (): void {
    [$code, , $err] = cli(['run'], directory: tempDir());
    same(2, $code);
    has('config.example.php', $err);
});

test('cli: test-email', function (): void {
    $dir = tempDir();
    file_put_contents("$dir/config.php", "<?php return ['sites' => ['shop.example'], 'alerts' => ['to' => 'o@shop.example']];");
    $mailer = new FakeMailer();
    same(0, cli(['test-email'], mailer: $mailer, directory: $dir)[0]);
    same(1, count($mailer->sent));
    $mailer->works = false;
    same(1, cli(['test-email'], mailer: $mailer, directory: $dir)[0]);
});

test('runner: an unsent link alert is retried before the links are due again', function (): void {
    [$runner, $transport, $mailer] = world();
    $transport->pages['https://shop.example/a'] = [404];
    $mailer->works = false;
    $start = time();
    same(false, $runner->run(now: $start));
    $mailer->works = true;
    $requests = count($transport->requests);
    same(true, $runner->run(now: $start + 300));
    same($requests + 1, count($transport->requests), 'links were not requested again');
    same(1, count($mailer->sent));
    has('links: OK -> WARN', $mailer->sent[0]['body']);
    $runner->run(now: $start + 600);
    same(1, count($mailer->sent));
});

test('status page: checks keep their order after one is saved again', function (): void {
    $config = config();
    $store = Store::open(':memory:');
    foreach (['http', 'links', 'dns', 'http'] as $name) {
        $store->saveState('Shop', new Result($name, Result::OK, ''), 1, 'ok', null, 0);
    }
    $store->setLastRun(1);
    $html = StatusPage::render($config, $store, 2);
    ok(strpos($html, 'HTTP') < strpos($html, 'DNS') && strpos($html, 'DNS') < strpos($html, 'LINKS'), 'order');
});

test('htaccess: nothing in public/ overrides a password', function (): void {
    lacks('Require all granted', (string) file_get_contents(__DIR__ . '/../public/.htaccess'));
    foreach (['src', 'bin', 'data', 'tests', 'scripts', 'docs'] as $folder) {
        has('Require all denied', (string) file_get_contents(__DIR__ . "/../$folder/.htaccess"));
    }
});

test('alerts: a site that swings between fail and warn is still reported, once', function (): void {
    $row = null;
    $changes = [];
    foreach (['ok', 'fail', 'warn', 'fail', 'warn', 'fail'] as $status) {
        $next = AlertState::next($row, $status, 2);
        if ($next['change'] !== null) {
            $changes[] = $next['change']['to'];
            $next = ['alerted' => $next['change']['to'], 'pending' => null, 'count' => 0];
        }
        $row = ['alerted' => $next['alerted'], 'pending' => $next['pending'], 'pending_count' => $next['count']];
    }
    same(['warn'], $changes);
});

test('mail: long lines are folded and the text survives', function (): void {
    $body = "First line\nhttps://shop.example/" . str_repeat('%D9%85', 200) . "\nمتجر\n";
    $encoded = PhpMailFunction::encodeBody($body);
    foreach (explode("\r\n", $encoded) as $line) {
        ok(strlen($line) <= 76, 'line too long');
    }
    same($body, str_replace("\r\n", "\n", quoted_printable_decode($encoded)));
});

test('htaccess: copies of the config are denied too', function (): void {
    preg_match('/<FilesMatch "(.+)">/', (string) file_get_contents(__DIR__ . '/../.htaccess'), $m);
    foreach (['config.php', 'config.php.bak', 'config.php~', 'config-old.php', '.env', 'health.sqlite'] as $file) {
        ok(preg_match("#{$m[1]}#", $file) === 1, "$file is served");
    }
    same(0, preg_match("#{$m[1]}#", 'index.php'));
});

test('runner: a failed DNS lookup on this server stores no down sample and sends no mail', function (): void {
    $config = config(['alerts' => ['to' => 'owner@shop.example', 'confirm_after' => 1]]);
    $dns = new FakeResolver(['A shop.example' => null, 'AAAA shop.example' => null]);
    $mailer = new FakeMailer();
    $store = Store::open(':memory:');
    $runner = new Runner($config, monitor($dns, new FakeTransport()), $store, $mailer);
    $start = time();
    $runner->run(now: $start);
    $runner->run(now: $start + 300);
    same(null, $store->uptime('Shop', $start - 1), 'no sample');
    same([], array_filter($mailer->sent, static fn (array $m): bool => str_contains($m['subject'], 'http')));
});

test('status page: no automatic reload, and each day of the bars can be read as text', function (): void {
    [$runner, , , $store, $config] = world();
    $now = time();
    $runner->run(now: $now);
    $html = StatusPage::render($config, $store, $now);
    lacks('http-equiv="refresh"', $html);
    has('<span class="sr">' . gmdate('Y-m-d', $now) . ': 100%</span>', $html);
    has('<span class="sr">' . gmdate('Y-m-d', $now - 86400) . ': no data</span>', $html);
});

test('cli: --version works after a command, and test-email refuses extra arguments', function (): void {
    foreach ([['check', 'shop.example', '--version'], ['run', '--version'], ['--version']] as $arguments) {
        same([0, "0.1.0\n"], array_slice(cli($arguments), 0, 2), implode(' ', $arguments));
    }
    $package = json_decode((string) file_get_contents(__DIR__ . '/../package.json'), true, flags: JSON_THROW_ON_ERROR);
    same($package['version'], HealthCheck\VERSION, 'VERSION matches package.json');
    $dir = tempDir();
    file_put_contents("$dir/config.php", "<?php return ['sites' => ['shop.example'], 'alerts' => ['to' => 'o@shop.example']];");
    $mailer = new FakeMailer();
    [$code, , $err] = cli(['test-email', 'extra'], mailer: $mailer, directory: $dir);
    same(2, $code);
    has('unexpected argument: extra', $err);
    same([], $mailer->sent);
});

test('cli: a lock file that cannot be written is named, not taken for another run', function (): void {
    $dir = tempDir();
    file_put_contents("$dir/config.php", "<?php return ['sites' => ['shop.example']];");
    mkdir("$dir/data/health.sqlite.lock", 0777, true);
    [$code, , $err] = cli(['run'], directory: $dir);
    same(1, $code);
    has('Cannot write the lock file', $err);
    lacks('Another run', $err);
});
