<?php

declare(strict_types=1);

namespace HealthCheck;

use HealthCheck\Net\Url;

/** One monitored website. */
final class Site
{
    /** @param list<string> $dkimSelectors */
    public function __construct(
        public readonly string $name,
        public readonly Url $url,
        public readonly ?string $emailDomain,
        public readonly array $dkimSelectors = [],
        public readonly bool $emailChecks = true,
        public readonly bool $checkLinks = true,
        public readonly ?string $expectText = null,
    ) {
    }

    /**
     * @param array<string, mixed> $options the keys of one entry under "sites" in config.php
     * @throws ConfigError
     */
    public static function fromArray(array $options): self
    {
        $known = ['name', 'url', 'email_domain', 'dkim_selectors', 'email_checks', 'check_links', 'expect_text'];
        $unknown = array_diff(array_keys($options), $known);
        if ($unknown !== []) {
            throw new ConfigError('unknown site option: ' . implode(', ', $unknown));
        }
        $text = $options['url'] ?? null;
        if (!is_string($text) || $text === '') {
            throw new ConfigError('every site needs a "url"');
        }
        if (!str_contains($text, '://')) {
            $text = "https://$text";
        }
        $url = Url::parse($text);
        if ($url === null) {
            throw new ConfigError("not a usable http or https URL: $text");
        }
        foreach (['name', 'email_domain', 'expect_text'] as $key) {
            if (isset($options[$key]) && !is_string($options[$key])) {
                throw new ConfigError("\"$key\" must be text");
            }
        }
        foreach (['email_checks', 'check_links'] as $key) {
            if (isset($options[$key]) && !is_bool($options[$key])) {
                throw new ConfigError("\"$key\" must be true or false");
            }
        }

        $emailDomain = $url->isIp() ? null : (string) preg_replace('/^www\./', '', $url->host);
        if (($options['email_domain'] ?? '') !== '') {
            $emailDomain = Url::host($options['email_domain']);
            if ($emailDomain === null || filter_var($emailDomain, FILTER_VALIDATE_IP)) {
                throw new ConfigError("\"email_domain\" is not a domain name: {$options['email_domain']}");
            }
        }

        $selectors = $options['dkim_selectors'] ?? [];
        if (!is_array($selectors)) {
            throw new ConfigError('"dkim_selectors" must be a list');
        }
        foreach ($selectors as $selector) {
            if (!is_string($selector) || !preg_match('/^[A-Za-z0-9_](?:[A-Za-z0-9_.-]{0,61}[A-Za-z0-9_])?$/D', $selector)) {
                throw new ConfigError('invalid DKIM selector');
            }
        }

        $name = trim($options['name'] ?? '');

        return new self(
            $name === '' ? $url->host : $name,
            $url,
            $emailDomain,
            array_values(array_unique($selectors)),
            $options['email_checks'] ?? true,
            $options['check_links'] ?? true,
            $options['expect_text'] ?? null,
        );
    }
}
