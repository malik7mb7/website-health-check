<?php

declare(strict_types=1);

use HealthCheck\Net\Blocked;
use HealthCheck\Net\Guard;
use HealthCheck\Net\SystemResolver;
use HealthCheck\Net\Url;
use HealthCheck\Text;

test('url: parses and rebuilds', function (): void {
    same('https://example.com/', (string) url('HTTPS://Example.COM.'));
    same('http://example.com:8080/a?b=1', (string) url('http://example.com:8080/a?b=1#frag'));
    same('https://example.com/', (string) url('https://example.com:443/'));
    same('http://[2606:4700::1111]/', (string) url('http://[2606:4700::1111]/'));
});

test('url: refuses what must not be requested', function (): void {
    $bad = [
        'ftp://example.com/', 'file:///etc/passwd', 'gopher://example.com/', 'http://user:pass@example.com/',
        'http://evil.example@127.0.0.1/', 'http://localhost/', 'http://intranet/', 'http://2130706433/',
        'http://127.1/', 'http://0x7f.0.0.1/', 'http://example.com:0/', 'http://example.com:70000/',
        "http://example.com/\nHost: evil", 'http://exa mple.com/', 'http:\\\\example.com\\', 'http://%31%32%37.0.0.1/',
        'http://[::1/', '//example.com/', 'example.com', '',
    ];
    foreach ($bad as $text) {
        same(null, Url::parse($text), json_encode($text) . ':');
    }
});

test('url: resolves relative links', function (): void {
    $base = url('https://example.com/a/b/c?x=1');
    $cases = [
        'd' => 'https://example.com/a/b/d',
        '../d' => 'https://example.com/a/d',
        '../../../../d' => 'https://example.com/d',
        './' => 'https://example.com/a/b/',
        '/root?q=a b' => 'https://example.com/root?q=a%20b',
        '?y=2' => 'https://example.com/a/b/c?y=2',
        '//other.example/p' => 'https://other.example/p',
        'http://other.example/' => 'http://other.example/',
        '#top' => 'https://example.com/a/b/c?x=1',
        'page.html#part' => 'https://example.com/a/b/page.html',
    ];
    foreach ($cases as $reference => $expected) {
        same($expected, (string) $base->resolve((string) $reference), "$reference:");
    }
    foreach (['mailto:a@example.com', 'tel:+962790000000', 'javascript:alert(1)', 'data:text/plain,x'] as $reference) {
        same(null, $base->resolve($reference), "$reference:");
    }
});

test('url: encodes Arabic paths and international domains', function (): void {
    same('https://example.com/%D9%85%D9%82%D8%A7%D9%84', (string) url('https://example.com/مقال'));
    if (!function_exists('idn_to_ascii')) {
        throw new Skipped('the intl extension is not loaded');
    }
    ok(str_starts_with(url('https://موقع.الاردن/')->host, 'xn--'), 'an Arabic domain becomes punycode');
});

test('guard: private, reserved and special addresses are not public', function (): void {
    $blocked = [
        '0.0.0.0', '10.1.2.3', '100.64.0.1', '127.0.0.1', '127.255.255.254', '169.254.169.254', '172.16.0.1',
        '172.31.255.255', '192.0.0.8', '192.0.2.1', '192.168.1.1', '198.18.0.1', '198.51.100.7', '203.0.113.9',
        '224.0.0.1', '255.255.255.255', '::', '::1', '::ffff:127.0.0.1', '::ffff:8.8.8.8', 'fe80::1', 'fc00::1',
        'fd12:3456::1', 'ff02::1', '2001:db8::1', '2002:7f00:1::', '64:ff9b::7f00:1', '3fff::1', 'not an address',
    ];
    foreach ($blocked as $ip) {
        same(false, Guard::isPublic($ip), "$ip:");
    }
    foreach (['8.8.8.8', '1.1.1.1', '172.32.0.1', '100.128.0.1', PUBLIC_IP, '2606:4700::1111', '2a00:1450:4001::1'] as $ip) {
        same(true, Guard::isPublic($ip), "$ip:");
    }
});

test('guard: one private address among public ones blocks the host', function (): void {
    $guard = new Guard(new FakeResolver(['A mixed.example' => [PUBLIC_IP, '10.0.0.1']]));
    try {
        $guard->addresses('mixed.example');
        throw new Exception('not blocked');
    } catch (Blocked $e) {
        same(Blocked::UNSAFE, $e->reason);
    }
});

test('guard: a host without an address is a DNS problem', function (): void {
    foreach ([[], null] as $answer) {
        $guard = new Guard(new FakeResolver(['A gone.example' => $answer, 'AAAA gone.example' => $answer]));
        try {
            $guard->addresses('gone.example');
            throw new Exception('not blocked');
        } catch (Blocked $e) {
            same($answer === null ? Blocked::LOOKUP : Blocked::DNS, $e->reason);
            has($answer === null ? 'failed' : 'no A or AAAA', $e->getMessage());
        }
    }
});

test('fetcher: follows redirects and adds up the time', function (): void {
    $transport = new FakeTransport([
        'http://a.example/' => [301, '', 'https://a.example/', 20],
        'https://a.example/' => [200, 'hello', null, 30],
    ]);
    $response = fetcher($transport)->fetch(url('http://a.example/'));
    same(200, $response->status);
    same('https://a.example/', $response->url);
    same(50, $response->ms);
    same([[PUBLIC_IP], [PUBLIC_IP]], $transport->pinned);
});

test('fetcher: a redirect to a private address is not followed', function (): void {
    foreach (['http://127.0.0.1/', 'http://169.254.169.254/latest/meta-data/', 'http://internal.example/'] as $target) {
        $transport = new FakeTransport(['https://a.example/' => [302, '', $target]]);
        $dns = new FakeResolver(['A internal.example' => ['192.168.0.10']], true);
        $response = fetcher($transport, $dns)->fetch(url('https://a.example/'));
        same('unsafe', $response->errorKind, "$target:");
        same(['GET https://a.example/'], $transport->requests, "$target:");
    }
});

test('fetcher: unusual ports only on the monitored host', function (): void {
    $transport = new FakeTransport(['https://a.example/' => [302, '', 'http://b.example:6379/'], 'http://a.example:8080/' => [200]]);
    $response = fetcher($transport)->fetch(url('https://a.example/'));
    same('unsafe', $response->errorKind);
    has('port 6379', (string) $response->error);
    same(200, fetcher($transport)->fetch(url('http://a.example:8080/'))->status);
    same('unsafe', fetcher($transport)->fetch(url('http://b.example:8080/'), 'GET', url('http://a.example:8080/'))->errorKind);
});

test('fetcher: gives up on a redirect loop', function (): void {
    $transport = new FakeTransport(['https://a.example/' => [302, '', '/']]);
    $response = fetcher($transport)->fetch(url('https://a.example/'));
    same('redirects', $response->errorKind);
    same(6, count($transport->requests));
});

test('resolver: joins long TXT records and formats the others', function (): void {
    $records = [
        ['type' => 'TXT', 'txt' => 'ignored', 'entries' => ['v=spf1 ', '-all']],
        ['type' => 'TXT', 'txt' => 'plain'],
        ['type' => 'CNAME', 'target' => 'x.example'],
    ];
    same(['v=spf1 -all', 'plain'], SystemResolver::values($records, 'TXT'));
    same(['10 mx.example', '0 .'], SystemResolver::values([
        ['type' => 'MX', 'pri' => 10, 'target' => 'mx.example'],
        ['type' => 'MX', 'pri' => 0, 'target' => ''],
    ], 'MX'));
});

test('text: cleans what comes from remote servers', function (): void {
    same('a b c', Text::clean("a\r\nb\x1bc"));
    same('abc', Text::clean("a\u{202E}bc"));
    same('مر...', Text::clean('مرحبا', 5));
});

test('text: C1 controls and bytes that are not UTF-8 never reach a terminal', function (): void {
    // U+009B is CSI and U+009D is OSC: some terminals obey them like ESC [ and ESC ].
    same('a 2J b 0;title c', Text::clean("a\u{9B}2J b\u{9D}0;title\u{7}c"));
    same('a?2J?b', Text::clean("a\x9B2J\xFFb"));
    same('?', Text::clean("\xC2"), 'a cut sequence');
    same('مرحبا € 😀', Text::clean('مرحبا € 😀'), 'valid UTF-8 is kept');
});
