<?php

declare(strict_types=1);

use HealthCheck\Checks\DkimCheck;
use HealthCheck\Checks\DmarcCheck;
use HealthCheck\Checks\SpfCheck;
use HealthCheck\Checks\Tags;
use HealthCheck\Result;

/** @param array<string, list<string>|null> $records */
function spf(array $records): Result
{
    return (new SpfCheck(new FakeResolver($records)))->run('shop.example');
}

function spfRecord(string $record): Result
{
    return spf(['TXT shop.example' => ['unrelated=1', $record]]);
}

test('spf: a closed record is fine', function (): void {
    foreach (['v=spf1 -all', 'v=spf1 ip4:192.0.2.0/24 ip6:2001:db8::/32 mx a ~all', 'V=SPF1 a/24 mx:mail.example//64 -all exp=why.example'] as $record) {
        same(Result::OK, spfRecord($record)->status, "$record:");
    }
});

test('spf: missing, doubled or unreadable records', function (): void {
    same(Result::FAIL, spf([])->status);
    same(Result::FAIL, spfRecord('v=spf10 -all')->status);
    has('2 SPF records', spf(['TXT shop.example' => ['v=spf1 -all', 'v=spf1 ~all']])->message);
    same(Result::UNKNOWN, spf(['TXT shop.example' => null])->status);
});

test('spf: weak endings', function (): void {
    same(Result::FAIL, spfRecord('v=spf1 +all')->status);
    same(Result::FAIL, spfRecord('v=spf1 all')->status);
    same(Result::WARN, spfRecord('v=spf1 ?all')->status);
    same(Result::WARN, spfRecord('v=spf1 mx')->status);
    same(Result::WARN, spfRecord('v=spf1 ptr -all')->status);
});

test('spf: syntax errors', function (): void {
    foreach (['v=spf1 ipv4:192.0.2.1 -all', 'v=spf1 ip4:999.0.0.1 -all', 'v=spf1 ip4:192.0.2.0/40 -all', 'v=spf1 include -all', 'v=spf1 redirect=a.example redirect=b.example'] as $record) {
        same(Result::FAIL, spfRecord($record)->status, "$record:");
    }
});

test('spf: counts lookups through includes', function (): void {
    $records = [
        'TXT shop.example' => ['v=spf1 include:one.example mx -all'],
        'TXT one.example' => ['v=spf1 a include:two.example -all'],
        'TXT two.example' => ['v=spf1 mx ?all'],
    ];
    $result = spf($records);
    // include:one, a, include:two, mx, and the final mx. "?all" inside an include is not a warning.
    same(5, $result->data['lookups']);
    same(Result::OK, $result->status);

    $records['TXT shop.example'] = ['v=spf1 include:one.example a mx exists:x.example a:b.example a:c.example a:d.example a:e.example -all'];
    $result = spf($records);
    same(Result::FAIL, $result->status);
    has('the limit is 10', $result->message);
});

test('spf: redirect replaces the policy and is ignored beside all', function (): void {
    $result = spf(['TXT shop.example' => ['v=spf1 redirect=_spf.example'], 'TXT _spf.example' => ['v=spf1 ?all']]);
    same(Result::WARN, $result->status);
    same(1, $result->data['lookups']);
    $result = spf(['TXT shop.example' => ['v=spf1 -all redirect=nowhere.example']]);
    same(Result::OK, $result->status);
    same(0, $result->data['lookups']);
});

test('spf: broken includes and loops fail', function (): void {
    has('has no SPF record', spfRecord('v=spf1 include:nowhere.example -all')->message);
    has('loop', spfRecord('v=spf1 include:shop.example -all')->message);
    same(Result::UNKNOWN, spf(['TXT shop.example' => ['v=spf1 include:x.example -all'], 'TXT x.example' => null])->status);
});

test('spf: terms after all and macros are not followed', function (): void {
    same(Result::OK, spfRecord('v=spf1 -all include:nowhere.example')->status);
    same(Result::OK, spfRecord('v=spf1 include:%{d}.example -all')->status);
});

test('spf: a huge tree of includes stops querying', function (): void {
    $records = ['TXT shop.example' => ['v=spf1 include:n0.example -all']];
    for ($i = 0; $i < 200; $i++) {
        $records["TXT n$i.example"] = ['v=spf1 include:n' . ($i + 1) . '.example -all'];
    }
    $dns = new FakeResolver($records);
    same(Result::FAIL, (new SpfCheck($dns))->run('shop.example')->status);
    ok(count($dns->asked) <= 21, count($dns->asked) . ' queries');
});

test('tags: parses and refuses duplicates', function (): void {
    same(['v' => 'DMARC1', 'p' => 'none'], Tags::parse('v=DMARC1; p = none ;'));
    same(null, Tags::parse('v=DMARC1; p=none; p=reject'));
});

function rsaKey(int $bits): string
{
    // A public key built from a fixed modulus size: only its length matters here.
    $der = static function (string $tag, string $value): string {
        $length = strlen($value);
        $encoded = $length < 128 ? chr($length) : (($length < 256) ? "\x81" . chr($length) : "\x82" . pack('n', $length));

        return $tag . $encoded . $value;
    };
    $modulus = "\x00\xC3" . str_repeat("\xA5", intdiv($bits, 8) - 2) . "\x01";
    $rsa = $der("\x30", $der("\x02", $modulus) . $der("\x02", "\x01\x00\x01"));
    $algorithm = $der("\x30", $der("\x06", "\x2A\x86\x48\x86\xF7\x0D\x01\x01\x01") . "\x05\x00");

    return base64_encode($der("\x30", $algorithm . $der("\x03", "\x00" . $rsa)));
}

/** @param list<string>|null $answer */
function dkim(?array $answer): Result
{
    return (new DkimCheck(new FakeResolver(['TXT s1._domainkey.shop.example' => $answer])))->run('shop.example', 's1');
}

test('dkim: key sizes', function (): void {
    $result = dkim(['v=DKIM1; k=rsa; p=' . rsaKey(2048)]);
    same('dkim:s1', $result->check);
    same(Result::OK, $result->status, $result->message);
    same(2048, $result->data['bits']);
    same(Result::WARN, dkim(['p=' . rsaKey(1024)])->status);
    same(Result::FAIL, dkim(['p=' . rsaKey(512)])->status);
});

test('dkim: problems', function (): void {
    same(Result::FAIL, dkim([])->status);
    same(Result::UNKNOWN, dkim(null)->status);
    has('revoked', dkim(['v=DKIM1; p='])->message);
    has('base64', dkim(['v=DKIM1; p=***'])->message);
    has('cannot be read', dkim(['v=DKIM1; p=aGVsbG8='])->message);
    has('"v" tag', dkim(['k=rsa; v=DKIM1; p=' . rsaKey(2048)])->message);
    has('"v" tag', dkim(['v=DKIM2; p=' . rsaKey(2048)])->message);
    same(Result::WARN, dkim(['p=' . rsaKey(2048), 'p=' . rsaKey(2048)])->status);
    has('testing', dkim(['v=DKIM1; t=y:s; p=' . rsaKey(2048)])->message);
});

test('dkim: ed25519 and folded keys', function (): void {
    same(Result::OK, dkim(['v=DKIM1; k=ed25519; p=' . base64_encode(str_repeat('k', 32))])->status);
    same(Result::FAIL, dkim(['v=DKIM1; k=ed25519; p=' . base64_encode('short')])->status);
    same(Result::OK, dkim(['v=DKIM1; p=' . chunk_split(rsaKey(2048), 40, ' ')])->status);
});

/** @param array<string, list<string>|null> $records */
function dmarc(array $records, string $domain = 'shop.example'): Result
{
    return (new DmarcCheck(new FakeResolver($records)))->run($domain);
}

function dmarcRecord(string $record): Result
{
    return dmarc(['TXT _dmarc.shop.example' => [$record]]);
}

test('dmarc: policies', function (): void {
    same(Result::OK, dmarcRecord('v=DMARC1; p=reject; rua=mailto:a@shop.example')->status);
    same(Result::OK, dmarcRecord('v = DMARC1; p=quarantine')->status);
    has('no "rua"', dmarcRecord('v=DMARC1; p=reject')->message);
    same(Result::WARN, dmarcRecord('v=DMARC1; p=none; rua=mailto:a@shop.example')->status);
    same(Result::WARN, dmarcRecord('v=DMARC1; p=reject; t=y')->status);
    has('pct', dmarcRecord('v=DMARC1; p=reject; pct=50')->message);
});

test('dmarc: records receivers ignore', function (): void {
    same(Result::FAIL, dmarc([])->status);
    // The version tag must come first and is case sensitive.
    same(Result::FAIL, dmarcRecord('p=reject; v=DMARC1')->status);
    same(Result::FAIL, dmarcRecord('v=dmarc1; p=reject')->status);
    has('discard', dmarc(['TXT _dmarc.shop.example' => ['v=DMARC1; p=none', 'v=DMARC1; p=reject']])->message);
    same(Result::UNKNOWN, dmarc(['TXT _dmarc.shop.example' => null])->status);
    same(Result::UNKNOWN, dmarc(['TXT _dmarc.example' => null])->status);
});

test('dmarc: invalid or missing p follows RFC 9989 section 4.10.1', function (): void {
    foreach (['v=DMARC1', 'v=DMARC1; p=block', 'v=DMARC1; p=reject; sp=maybe'] as $record) {
        same(Result::FAIL, dmarcRecord($record)->status, "$record:");
        $result = dmarcRecord("$record; rua=mailto:a@shop.example");
        same(Result::WARN, $result->status, "$record with rua:");
        same('none', $result->data['policy']);
    }
});

test('dmarc: a subdomain inherits sp, or p', function (): void {
    $records = ['TXT _dmarc.shop.example' => ['v=DMARC1; p=reject; sp=none']];
    $result = dmarc($records, 'mail.shop.example');
    same(Result::WARN, $result->status);
    has('sp=none (from _dmarc.shop.example)', $result->message);
    // The domain itself uses p, not sp.
    same(Result::OK, dmarc($records)->status);
    has('p=reject', dmarc(['TXT _dmarc.shop.example' => ['v=DMARC1; p=reject']], 'a.b.shop.example')->message);
});

test('dmarc: the organizational domain wins over a public suffix record', function (): void {
    $records = [
        'TXT _dmarc.shop.com.jo' => ['v=DMARC1; p=reject'],
        'TXT _dmarc.com.jo' => ['v=DMARC1; p=none; psd=y'],
    ];
    has('from _dmarc.shop.com.jo', dmarc($records, 'mail.shop.com.jo')->message);
    unset($records['TXT _dmarc.shop.com.jo']);
    has('from _dmarc.com.jo', dmarc($records, 'mail.shop.com.jo')->message);
});

test('dmarc: psd=n stops the walk', function (): void {
    $dns = new FakeResolver([
        'TXT _dmarc.shop.example' => ['v=DMARC1; p=quarantine; psd=n'],
        'TXT _dmarc.example' => ['v=DMARC1; p=reject'],
    ]);
    has('p=quarantine', (new DmarcCheck($dns))->run('mail.shop.example')->message);
    ok(!in_array('TXT _dmarc.example', $dns->asked, true), 'walked past psd=n');
});

test('dmarc: long names are walked in at most eight queries', function (): void {
    $dns = new FakeResolver();
    (new DmarcCheck($dns))->run('a.b.c.d.e.f.g.h.i.j.mail.example.com');
    same(8, count($dns->asked));
    same('TXT _dmarc.g.h.i.j.mail.example.com', $dns->asked[1]);
});

test('spf: records that let anyone send are failures', function (): void {
    $open = ['TXT shop.example' => ['v=spf1 include:bad.example -all'], 'TXT bad.example' => ['v=spf1 +all']];
    same(Result::FAIL, spf($open)->status);
    // The same include with a "-" qualifier lets nobody pass.
    $open['TXT shop.example'] = ['v=spf1 -include:bad.example -all'];
    same(Result::OK, spf($open)->status);
    same(Result::FAIL, spfRecord('v=spf1 ip4:0.0.0.0/0 -all')->status);
    same(Result::FAIL, spfRecord('v=spf1 ip6:::/0 -all')->status);
    same(Result::OK, spfRecord('v=spf1 -ip4:0.0.0.0/0 -all')->status);
});

test('dkim: h and s must allow email signed with sha256', function (): void {
    $key = '; p=' . rsaKey(2048);
    same(Result::FAIL, dkim(["h=sha1$key"])->status);
    same(Result::FAIL, dkim(["s=tlsrpt$key"])->status);
    same(Result::OK, dkim(["h=sha1:sha256; s=email$key"])->status);
});

test('dmarc: duplicate records fall back to the parent domain', function (): void {
    $result = dmarc([
        'TXT _dmarc.a.shop.example' => ['v=DMARC1; p=none', 'v=DMARC1; p=reject'],
        'TXT _dmarc.shop.example' => ['v=DMARC1; p=reject'],
    ], 'a.shop.example');
    same(Result::WARN, $result->status);
    has('_dmarc.shop.example applies instead', $result->message);
});
