<?php

declare(strict_types=1);

namespace HealthCheck\Checks;

use HealthCheck\Net\Resolver;
use HealthCheck\Result;

/** The DKIM public key of one selector (RFC 6376, RFC 8301, RFC 8463). */
final class DkimCheck
{
    public function __construct(private readonly Resolver $resolver)
    {
    }

    public function run(string $domain, string $selector): Result
    {
        $check = "dkim:$selector";
        $name = "$selector._domainkey.$domain";
        $txt = $this->resolver->lookup($name, 'TXT');
        if ($txt === null) {
            return new Result($check, Result::UNKNOWN, "DNS lookup for $name failed");
        }
        $records = array_values(array_filter($txt, static fn (string $t): bool => isset(Tags::parse($t)['p'])));
        if ($records === []) {
            return new Result($check, Result::FAIL, "no DKIM key at $name");
        }
        if (count($records) > 1) {
            return new Result($check, Result::WARN, "more than one DKIM key at $name; verifiers may pick either");
        }
        $tags = (array) Tags::parse($records[0]);
        if (isset($tags['v']) && ($tags['v'] !== 'DKIM1' || array_key_first($tags) !== 'v')) {
            return new Result($check, Result::FAIL, 'the "v" tag must come first and be "DKIM1"');
        }
        $list = static fn (string $value): array => array_map('trim', explode(':', strtolower($value)));
        // rsa-sha1 must not be used any more (RFC 8301).
        if (isset($tags['h']) && !in_array('sha256', $list($tags['h']), true)) {
            return new Result($check, Result::FAIL, 'the record only allows hash methods that verifiers reject; remove "h" or add sha256');
        }
        if (isset($tags['s']) && array_intersect(['*', 'email'], $list($tags['s'])) === []) {
            return new Result($check, Result::FAIL, 'the "s" tag says this key is not for email');
        }
        $key = (string) preg_replace('/\s+/', '', $tags['p']);
        if ($key === '') {
            return new Result($check, Result::FAIL, 'the key is revoked (empty "p" tag)');
        }
        $binary = base64_decode($key, true);
        if ($binary === false) {
            return new Result($check, Result::FAIL, 'the public key is not valid base64');
        }
        $type = strtolower($tags['k'] ?? 'rsa');
        $data = [];

        if ($type === 'ed25519') {
            if (strlen($binary) !== 32) {
                return new Result($check, Result::FAIL, 'the Ed25519 key must be 32 bytes');
            }
            $label = 'Ed25519 key';
        } elseif ($type === 'rsa') {
            $bits = self::rsaBits($binary);
            if ($bits === null) {
                return new Result($check, Result::FAIL, 'the RSA public key cannot be read');
            }
            $data = ['bits' => $bits];
            if ($bits < 1024) {
                return new Result($check, Result::FAIL, "RSA key of $bits bits; verifiers reject keys under 1024 bits", $data);
            }
            if ($bits < 2048) {
                return new Result($check, Result::WARN, "RSA key of $bits bits; 2048 is recommended", $data);
            }
            $label = "RSA key of $bits bits";
        } else {
            return new Result($check, Result::WARN, 'unknown key type');
        }
        if (in_array('y', array_map('trim', explode(':', $tags['t'] ?? '')), true)) {
            return new Result($check, Result::WARN, "$label, but the record is in testing mode (t=y)", $data);
        }

        return new Result($check, Result::OK, $label, $data);
    }

    private static function rsaBits(string $der): ?int
    {
        $pem = "-----BEGIN PUBLIC KEY-----\n" . chunk_split(base64_encode($der), 64, "\n") . "-----END PUBLIC KEY-----\n";
        $public = openssl_pkey_get_public($pem);
        $details = $public === false ? false : openssl_pkey_get_details($public);
        while (openssl_error_string() !== false) {
            // Empty OpenSSL's error queue so these do not show up in later checks.
        }

        return $details === false || $details['type'] !== OPENSSL_KEYTYPE_RSA ? null : (int) $details['bits'];
    }
}
