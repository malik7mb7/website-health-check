<?php

declare(strict_types=1);

namespace HealthCheck\Net;

/**
 * An http or https URL, rebuilt from validated parts. What curl receives is
 * exactly what the guard looked at, so the two cannot disagree about the host.
 */
final class Url
{
    private function __construct(
        public readonly string $scheme,
        public readonly string $host,
        public readonly int $port,
        public readonly string $path,
        public readonly ?string $query,
    ) {
    }

    /** Returns null when the text is not a URL this tool is willing to request. */
    public static function parse(string $url): ?self
    {
        $url = trim($url);
        if ($url === '' || strlen($url) > 2000 || preg_match('/[\x00-\x20\x7F\\\\]/', $url)) {
            return null;
        }
        if (!preg_match('~^(https?)://([^/?#]*)([^?#]*)(?:\?([^#]*))?(?:#.*)?$~i', $url, $m)) {
            return null;
        }
        $scheme = strtolower($m[1]);
        $authority = $m[2];
        // User names and passwords in URLs are refused.
        if ($authority === '' || str_contains($authority, '@')) {
            return null;
        }
        if (!preg_match('~^(\[[0-9a-fA-F:.]+\]|[^:\[\]]+)(?::(\d{1,5}))?$~', $authority, $a)) {
            return null;
        }
        $host = self::host($a[1]);
        if ($host === null) {
            return null;
        }
        $port = isset($a[2]) ? (int) $a[2] : ($scheme === 'https' ? 443 : 80);
        if ($port < 1 || $port > 65535) {
            return null;
        }
        $path = ($m[3] ?? '') === '' ? '/' : self::encode($m[3]);
        $query = isset($m[4]) ? self::encode($m[4]) : null;

        return new self($scheme, $host, $port, $path, $query);
    }

    /** Lowercase ASCII host name, or an IP address without brackets. Null when it is neither. */
    public static function host(string $host): ?string
    {
        if (str_starts_with($host, '[')) {
            $ip = substr($host, 1, -1);

            return filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) ? strtolower($ip) : null;
        }
        if (filter_var($host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            return $host;
        }
        $host = rtrim($host, '.');
        if (preg_match('/[^\x00-\x7F]/', $host)) {
            // Arabic and other international domain names need the intl extension.
            $ascii = function_exists('idn_to_ascii') ? idn_to_ascii($host, IDNA_DEFAULT, INTL_IDNA_VARIANT_UTS46) : false;
            if ($ascii === false) {
                return null;
            }
            $host = $ascii;
        }
        $host = strtolower($host);
        // A dot is required and the last label must start with a letter. This refuses
        // "localhost" and numeric forms such as 2130706433, 0x7f.1 or 127.1.
        $pattern = '/^(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$/D';

        return strlen($host) <= 253 && preg_match($pattern, $host) ? $host : null;
    }

    private static function encode(string $part): string
    {
        return (string) preg_replace_callback(
            '/[^A-Za-z0-9\-._~:\/?\[\]@!$&\'()*+,;=%]/',
            static fn (array $m): string => rawurlencode($m[0]),
            $part
        );
    }

    /** Resolve a link found on a page. Returns null for mailto:, tel:, javascript: and the like. */
    public function resolve(string $reference): ?self
    {
        $reference = (string) preg_replace('/[\t\r\n]/', '', trim($reference, " \t\r\n\f"));
        $reference = explode('#', $reference, 2)[0];
        $reference = str_replace(' ', '%20', $reference);
        if ($reference === '') {
            return $this;
        }
        if (preg_match('~^[a-z][a-z0-9+.\-]*:~i', $reference)) {
            return self::parse($reference);
        }
        if (str_starts_with($reference, '//')) {
            return self::parse($this->scheme . ':' . $reference);
        }
        if (str_starts_with($reference, '?')) {
            return self::parse($this->origin() . $this->path . $reference);
        }
        [$path, $query] = array_pad(explode('?', $reference, 2), 2, null);
        if (!str_starts_with($path, '/')) {
            $path = substr($this->path, 0, (int) strrpos($this->path, '/') + 1) . $path;
        }

        return self::parse($this->origin() . self::removeDotSegments($path) . ($query === null ? '' : '?' . $query));
    }

    private static function removeDotSegments(string $path): string
    {
        $out = [];
        $segments = explode('/', substr($path, 1));
        $last = count($segments) - 1;
        foreach ($segments as $i => $segment) {
            $dots = str_ireplace('%2e', '.', $segment);
            if ($dots === '.' || $dots === '..') {
                if ($dots === '..') {
                    array_pop($out);
                }
                if ($i === $last) {
                    $out[] = '';
                }
                continue;
            }
            $out[] = $segment;
        }

        return '/' . implode('/', $out);
    }

    public function isIp(): bool
    {
        return filter_var($this->host, FILTER_VALIDATE_IP) !== false;
    }

    public function origin(): string
    {
        $host = str_contains($this->host, ':') ? "[{$this->host}]" : $this->host;
        $default = $this->scheme === 'https' ? 443 : 80;

        return $this->scheme . '://' . $host . ($this->port === $default ? '' : ':' . $this->port);
    }

    public function __toString(): string
    {
        return $this->origin() . $this->path . ($this->query === null ? '' : '?' . $this->query);
    }
}
