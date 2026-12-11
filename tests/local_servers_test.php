<?php

// The real curl and TLS code, against servers on 127.0.0.1.

declare(strict_types=1);

use HealthCheck\Checks\LinkCheck;
use HealthCheck\Checks\SslCheck;
use HealthCheck\Net\CurlTransport;
use HealthCheck\Net\Fetcher;
use HealthCheck\Net\StreamCertSource;

/** @return array{0: Fetcher, 1: string} a fetcher and the origin of the fixture site */
function local(): array
{
    static $port = null;
    $port ??= serve(['-S', '127.0.0.1:{port}', __DIR__ . '/fixtures/router.php']);
    // The name exists only in the fake resolver: curl can reach it only through the pinned address.
    $dns = new FakeResolver(['A site.test.example' => ['127.0.0.1']]);

    return [new Fetcher(localGuard($dns), new CurlTransport('fixture-agent/1.0', 2)), "http://site.test.example:$port"];
}

test('curl: connects to the pinned address and sends the user agent', function (): void {
    [$fetcher, $origin] = local();
    $response = $fetcher->fetch(url("$origin/agent"));
    same(200, $response->status, (string) $response->error);
    same('fixture-agent/1.0', $response->body);
});

test('curl: redirects, HEAD, size cap and timeout', function (): void {
    [$fetcher, $origin] = local();
    $moved = $fetcher->fetch(url("$origin/moved"));
    same([200, "$origin/ok", 'fine'], [$moved->status, $moved->url, $moved->body]);
    $head = $fetcher->fetch(url("$origin/ok"), 'HEAD');
    same([200, ''], [$head->status, $head->body]);
    $big = $fetcher->fetch(url("$origin/big"));
    same([200, 1_048_576], [$big->status, strlen($big->body)]);
    $slow = $fetcher->fetch(url("$origin/slow"));
    same('network', $slow->errorKind);
});

test('curl: link check against the local site', function (): void {
    [$fetcher, $origin] = local();
    $result = (new LinkCheck($fetcher, delayMs: 0))->run(url("$origin/"));
    same('warn', $result->status, $result->message);
    same(["$origin/missing"], array_column($result->data['broken'], 'url'));
    same(3, $result->data['checked']);
});

test('tls: reads the expiry of a certificate and says it is not trusted', function (): void {
    $dir = tempDir();
    // A minimal config, because some Windows installs of PHP have no openssl.cnf where OpenSSL looks.
    file_put_contents("$dir/openssl.cnf", "[req]\ndistinguished_name=dn\n[dn]\n");
    $options = ['config' => "$dir/openssl.cnf", 'private_key_bits' => 2048, 'digest_alg' => 'sha256'];
    $key = openssl_pkey_new($options);
    $request = $key ? openssl_csr_new(['commonName' => 'secure.test.example'], $key, $options) : false;
    $certificate = $request ? openssl_csr_sign($request, null, $key, 30, $options) : false;
    if (!$certificate) {
        throw new Skipped('OpenSSL cannot create a test certificate here');
    }
    openssl_x509_export($certificate, $certificatePem);
    openssl_pkey_export($key, $keyPem, null, $options);
    file_put_contents("$dir/server.pem", $certificatePem . $keyPem);
    file_put_contents("$dir/ca.pem", $certificatePem);

    $port = serve([__DIR__ . '/fixtures/tls-server.php', '{port}', "$dir/server.pem"]);

    $result = (new StreamCertSource(5))->certificate('secure.test.example', '127.0.0.1', $port);
    ok($result['error'] !== null, 'a self-signed certificate was trusted');
    ok(abs($result['expires'] - time() - 30 * 86400) < 3600, 'expiry');

    // The same certificate is trusted when it is given as the authority, and only for its own name.
    $trusted = new StreamCertSource(5, "$dir/ca.pem");
    same(null, $trusted->certificate('secure.test.example', '127.0.0.1', $port)['error']);
    ok($trusted->certificate('other.test.example', '127.0.0.1', $port)['error'] !== null, 'wrong name accepted');
});

test('tls: control characters in a certificate name do not reach the output', function (): void {
    $dir = tempDir();
    file_put_contents("$dir/openssl.cnf", "[req]\ndistinguished_name=dn\n[dn]\n");
    $options = ['config' => "$dir/openssl.cnf", 'private_key_bits' => 2048, 'digest_alg' => 'sha256', 'string_mask' => 'utf8only'];
    $key = openssl_pkey_new($options);
    // U+009B is CSI and U+009D is OSC: a terminal may obey them. No SAN, so the name check reports the CN.
    $subject = ['commonName' => "evil\u{9B}2J\u{9D}0;title\u{7}.example", 'organizationName' => "CA\u{9B}31m"];
    $request = $key ? openssl_csr_new($subject, $key, $options) : false;
    $certificate = $request ? openssl_csr_sign($request, null, $key, 30, $options) : false;
    if (!$certificate) {
        throw new Skipped('OpenSSL cannot create a test certificate here');
    }
    openssl_x509_export($certificate, $certificatePem);
    openssl_pkey_export($key, $keyPem, null, $options);
    file_put_contents("$dir/server.pem", $certificatePem . $keyPem);
    file_put_contents("$dir/ca.pem", $certificatePem);
    $port = serve([__DIR__ . '/fixtures/tls-server.php', '{port}', "$dir/server.pem"]);

    $dns = new FakeResolver(['A secure.test.example' => ['127.0.0.1']]);
    $check = new SslCheck(localGuard($dns), new StreamCertSource(5, "$dir/ca.pem"));
    $result = $check->run(url("https://secure.test.example:$port/"));
    same('fail', $result->status, $result->message);
    has('evil 2J 0;title .example', $result->message);
    $text = json_encode($result->toArray(), JSON_UNESCAPED_UNICODE);
    ok(preg_match('/[\x00-\x1F\x7F]|\xC2[\x80-\x9F]/', (string) $result->message . $result->data['issuer']) === 0, "control character in $text");
});

test('web: the status page reads no input and leaks nothing', function (): void {
    $dir = tempDir();
    file_put_contents("$dir/config.php", "<?php return ['sites' => ['shop.example'], 'alerts' => ['to' => 'secret-owner@shop.example']];");
    $port = serve(['-S', '127.0.0.1:{port}', '-t', __DIR__ . '/../public'], ['HEALTHCHECK_CONFIG' => "$dir/config.php"]);
    $get = static fn (string $path): string => (string) file_get_contents("http://127.0.0.1:$port$path", false, stream_context_create(['http' => ['ignore_errors' => true]]));

    $page = $get('/?url=http://127.0.0.1/&check=1&config=x');
    has('No results yet', $page);
    lacks('secret-owner', $page);
    lacks('127.0.0.1', $page);
    ok(!is_file("$dir/data/health.sqlite"), 'a web request must not create the database');

    $store = HealthCheck\Store::open("$dir/data/health.sqlite");
    $store->addSample('shop.example', time(), true, 42);
    $store->setLastRun(time());
    unset($store);
    has('response: 42 ms', $get('/'));

    file_put_contents("$dir/config.php", "<?php return ['sites' => []];");
    $error = $get('/');
    same('The status page is not available.', $error);

    file_put_contents("$dir/config.php", "<?php return ['sites' => ['shop.example'], 'status_page' => ['enabled' => false]];");
    same('Not found.', $get('/'));
});

test('bin: refuses to run for a web request', function (): void {
    $command = [PHP_BINARY, __DIR__ . '/../bin/healthcheck', '--version'];
    $run = static function (array $env) use ($command): string {
        $process = proc_open($command, [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, null, $env + getenv(), ['bypass_shell' => true]);
        $out = (string) stream_get_contents($pipes[1]);
        proc_close($process);

        return $out;
    };
    same("0.1.0\n", $run([]));
    same('', $run(['REQUEST_METHOD' => 'GET']));
});

test('bin: the CGI binary runs a command, or says why not', function (): void {
    $cgi = dirname(PHP_BINARY) . '/php-cgi' . (PHP_OS_FAMILY === 'Windows' ? '.exe' : '');
    if (!is_file($cgi)) {
        throw new Skipped('no php-cgi next to this PHP');
    }
    $run = static function (string $argv) use ($cgi): string {
        $env = getenv();
        unset($env['REQUEST_METHOD']);
        $command = [$cgi, '-q', '-d', "register_argc_argv=$argv", realpath(__DIR__ . '/../bin/healthcheck'), '--version'];
        $process = proc_open($command, [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, null, $env, ['bypass_shell' => true]);
        $out = (string) stream_get_contents($pipes[1]);
        proc_close($process);

        return $out;
    };
    has('0.1.0', $run('1'));
    // Some PHP versions pass the arguments even when asked not to; none may crash or stay silent.
    $without = $run('0');
    ok(str_contains($without, 'No arguments received') || str_contains($without, '0.1.0'), $without);
});
