<?php

declare(strict_types=1);

use HealthCheck\Checks\DnsCheck;
use HealthCheck\Checks\HttpCheck;
use HealthCheck\Checks\LinkCheck;
use HealthCheck\Checks\SslCheck;
use HealthCheck\Net\Guard;
use HealthCheck\Net\Response;
use HealthCheck\Result;

test('dns: addresses, name servers and mail servers', function (): void {
    $dns = new FakeResolver([
        'A shop.example' => [PUBLIC_IP],
        'NS shop.example' => ['ns2.example', 'ns1.example'],
        'MX shop.example' => ['0 .'],
    ]);
    $result = (new DnsCheck($dns))->run('shop.example', 'shop.example');
    same(Result::OK, $result->status);
    same(PUBLIC_IP . '; name servers: ns1.example, ns2.example; mail servers: none (null MX)', $result->message);
});

test('dns: no address, failed lookup, private address', function (): void {
    same(Result::FAIL, (new DnsCheck(new FakeResolver()))->run('shop.example', null)->status);
    same(Result::UNKNOWN, (new DnsCheck(new FakeResolver(['A shop.example' => null])))->run('shop.example', null)->status);
    same(Result::WARN, (new DnsCheck(new FakeResolver(['A shop.example' => ['10.0.0.1']])))->run('shop.example', null)->status);
});

function ssl(?int $expires, ?string $error = null, ?FakeResolver $dns = null): Result
{
    $check = new SslCheck(new Guard($dns ?? new FakeResolver([], true)), new FakeCerts($expires, $error), 14);

    return $check->run(url('https://shop.example/'), 1_800_000_000);
}

test('ssl: expiry and trust', function (): void {
    $now = 1_800_000_000;
    same(Result::OK, ssl($now + 60 * 86400)->status);
    $soon = ssl($now + 86400 + 100);
    same(Result::WARN, $soon->status);
    has('1 day left', $soon->message);
    has('expired', ssl($now - 5, 'certificate verify failed')->message);
    same(Result::FAIL, ssl($now + 60 * 86400, 'Peer certificate did not match')->status);
    has('connection refused', ssl(null)->message);
});

test('ssl: a failed lookup is unknown, not a certificate failure', function (): void {
    same(Result::UNKNOWN, ssl(1_900_000_000, null, new FakeResolver())->status);
});

test('ssl: never connects to a private address', function (): void {
    $result = ssl(1_900_000_000, null, new FakeResolver(['A shop.example' => ['127.0.0.1']]));
    same(Result::FAIL, $result->status);
    has('private or reserved', $result->message);
});

/** @param array<string, mixed> $pages */
function http(array $pages, ?string $expect = null): Result
{
    return (new HttpCheck(fetcher(new FakeTransport($pages)), 1000))->run(url('https://shop.example/'), $expect);
}

test('http: statuses, speed and expected text', function (): void {
    same(Result::OK, http(['https://shop.example/' => [200, 'Welcome']], 'Welcome')->status);
    has('expected text is missing', http(['https://shop.example/' => [200, 'Error establishing a database connection']], 'Welcome')->message);
    same(Result::WARN, http(['https://shop.example/' => [200, '', null, 1500]])->status);
    same(Result::FAIL, http(['https://shop.example/' => [500]])->status);
    same(Result::FAIL, http(['https://shop.example/' => [302]])->status);
    $down = http(['https://shop.example/' => new Response(0, 'https://shop.example/', error: 'Connection timed out', errorKind: 'network')]);
    same(Result::FAIL, $down->status);
    same('Connection timed out', $down->message);
});

/** @param array<string, mixed> $pages */
function links(array $pages, int $maxPages = 5, int $maxLinks = 50, ?FakeTransport &$transport = null, ?FakeResolver $dns = null): Result
{
    $transport = new FakeTransport($pages);

    return (new LinkCheck(fetcher($transport, $dns), $maxPages, $maxLinks, 0))->run(url('https://shop.example/'));
}

test('links: finds broken links and where they are', function (): void {
    $result = links([
        'https://shop.example/' => [200, '<a href="/about">a</a> <a href="gone">b</a> <img src="/logo.png">
            <a href="https://other.example/x">c</a> <a href="mailto:a@shop.example">m</a> <a href="#top">t</a>
            <link rel="preconnect" href="https://fonts.example"> <link rel="stylesheet" href="/style.css">'],
        'https://shop.example/about' => [200, '<a href="/old">old</a>'],
        'https://shop.example/logo.png' => [200],
        'https://shop.example/style.css' => [200],
        'https://other.example/x' => [500],
    ]);
    same(Result::WARN, $result->status);
    $broken = array_column($result->data['broken'], 'page', 'url');
    same([
        'https://shop.example/gone' => 'https://shop.example/',
        'https://other.example/x' => 'https://shop.example/',
        'https://shop.example/old' => 'https://shop.example/about',
    ], $broken);
});

test('links: all good', function (): void {
    $result = links(['https://shop.example/' => [200, '<a href="/a">a</a>'], 'https://shop.example/a' => [200]]);
    same(Result::OK, $result->status);
    has('1 link on 2 pages checked, none broken', $result->message);
});

test('links: private targets are skipped, never requested', function (): void {
    $dns = new FakeResolver(['A router.example' => ['192.168.1.1']], true);
    $transport = null;
    $result = links(['https://shop.example/' => [200, '<a href="http://127.0.0.1/admin">a</a>
        <a href="http://169.254.169.254/">b</a> <a href="http://router.example/">c</a>
        <a href="http://localhost/">d</a> <a href="http://shop.example:25/">e</a>']], transport: $transport, dns: $dns);
    same(Result::OK, $result->status);
    same(4, $result->data['skipped']);
    same(['GET https://shop.example/'], $transport->requests);
});

test('links: a restricted answer is not a broken link', function (): void {
    $result = links([
        'https://shop.example/' => [200, '<a href="https://social.example/me">a</a>'],
        'https://social.example/me' => [999],
    ]);
    same(Result::OK, $result->status);
    same(1, $result->data['skipped']);
});

test('links: HEAD that fails is confirmed with GET', function (): void {
    $transport = null;
    $result = links([
        'https://shop.example/' => [200, '<img src="/a.jpg">'],
        'HEAD https://shop.example/a.jpg' => [405],
        'GET https://shop.example/a.jpg' => [200],
    ], transport: $transport);
    same(Result::OK, $result->status);
    ok(in_array('GET https://shop.example/a.jpg', $transport->requests, true), 'no GET');
});

test('links: page and link limits', function (): void {
    $pages = ['https://shop.example/' => [200, '<a href="/p1">1</a><a href="/p2">2</a><a href="/p3">3</a>']];
    for ($i = 1; $i <= 3; $i++) {
        $pages["https://shop.example/p$i"] = [200, "<a href=\"/p{$i}x\">x</a>"];
        $pages["https://shop.example/p{$i}x"] = [200];
    }
    same(2, links($pages, maxPages: 2)->data['pages']);
    $result = links($pages, maxPages: 1, maxLinks: 2);
    same(2, $result->data['checked']);
    has('limit reached', $result->message);
});

test('links: another site is checked but not crawled', function (): void {
    $transport = null;
    links([
        'https://shop.example/' => [200, '<a href="https://other.example/">a</a>'],
        'https://other.example/' => [200, '<a href="https://other.example/deep">b</a>'],
    ], transport: $transport);
    same(['GET https://shop.example/', 'HEAD https://other.example/'], $transport->requests);
});

test('links: the start page redirects to www and crawling continues there', function (): void {
    $result = links([
        'https://shop.example/' => [301, '', 'https://www.shop.example/'],
        'https://www.shop.example/' => [200, '<a href="/a">a</a>'],
        'https://www.shop.example/a' => [200, '<a href="/b">b</a>'],
        'https://www.shop.example/b' => [200],
    ]);
    same(3, $result->data['pages']);
});

test('links: base tag and Arabic paths', function (): void {
    $transport = null;
    links([
        'https://shop.example/' => [200, '<base href="/ar/"><a href="مقال">a</a>'],
        'https://shop.example/ar/%D9%85%D9%82%D8%A7%D9%84' => [200],
    ], transport: $transport);
    same('GET https://shop.example/ar/%D9%85%D9%82%D8%A7%D9%84', $transport->requests[1]);
});

test('links: an unreadable start page is unknown', function (): void {
    same(Result::UNKNOWN, links(['https://shop.example/' => [500]])->status);
});

test('links: waits between requests', function (): void {
    $waits = [];
    $transport = new FakeTransport(['https://shop.example/' => [200, '<a href="/a">a</a>'], 'https://shop.example/a' => [200]]);
    (new LinkCheck(fetcher($transport), delayMs: 300, sleep: function (int $ms) use (&$waits): void {
        $waits[] = $ms;
    }))->run(url('https://shop.example/'));
    same([300, 300], $waits);
});

test('links: a redirect to mailto is not broken', function (): void {
    $result = links(['https://shop.example/' => [200, '<a href="/contact">c</a>'], 'https://shop.example/contact' => [302, '', 'mailto:a@shop.example']], maxPages: 1);
    same(Result::OK, $result->status, $result->message);
});

test('http: a redirect to another host or to plain HTTP is a warning', function (): void {
    $parked = http(['https://shop.example/' => [302, '', 'https://parking.example/for-sale'], 'https://parking.example/for-sale' => [200, 'For sale']]);
    same(Result::WARN, $parked->status, $parked->message);
    has('another host', $parked->message);
    $downgrade = http(['https://shop.example/' => [301, '', 'http://shop.example/'], 'http://shop.example/' => [200]]);
    same(Result::WARN, $downgrade->status, $downgrade->message);
    has('drops HTTPS', $downgrade->message);
    // The same site: www, another path, or from http to https.
    same(Result::OK, http(['https://shop.example/' => [301, '', 'https://www.shop.example/home'], 'https://www.shop.example/home' => [200]])->status);
    $upgrade = (new HttpCheck(fetcher(new FakeTransport(['http://www.shop.example/' => [301, '', 'https://shop.example/'], 'https://shop.example/' => [200]]))))->run(url('http://www.shop.example/'));
    same(Result::OK, $upgrade->status, $upgrade->message);
    // The expected text is still required, and its absence is the bigger problem.
    same(Result::FAIL, http(['https://shop.example/' => [302, '', 'https://parking.example/'], 'https://parking.example/' => [200, 'For sale']], 'Welcome')->status);
});

test('http: a DNS lookup that fails on this server is unknown; a name without an address fails', function (): void {
    $check = static fn (?array $answer): Result => (new HttpCheck(
        fetcher(new FakeTransport(), new FakeResolver(['A shop.example' => $answer, 'AAAA shop.example' => $answer])),
        1000
    ))->run(url('https://shop.example/'));
    $failed = $check(null);
    same(Result::UNKNOWN, $failed->status);
    has('DNS lookup for shop.example failed', $failed->message);
    same(Result::FAIL, $check([])->status);
});

test('links: a HEAD request without any answer is tried again with GET', function (): void {
    $transport = null;
    $result = links([
        'https://shop.example/' => [200, '<img src="/a.jpg">'],
        'HEAD https://shop.example/a.jpg' => new Response(0, 'https://shop.example/a.jpg', error: 'Empty reply from server', errorKind: 'network'),
        'GET https://shop.example/a.jpg' => [200],
    ], transport: $transport);
    same(Result::OK, $result->status);
    ok(in_array('GET https://shop.example/a.jpg', $transport->requests, true), 'no GET');
});
