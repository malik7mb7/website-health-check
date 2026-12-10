<?php

declare(strict_types=1);

namespace HealthCheck;

/** The settings from config.php, checked so that a typo is an error and not silently ignored. */
final class Config
{
    /** name => [default, minimum] */
    private const NUMBERS = [
        'timeout' => [10, 1],
        'slow_ms' => [3000, 1],
        'ssl_warn_days' => [14, 0],
        'max_pages' => [5, 1],
        'max_links' => [50, 0],
        'link_delay_ms' => [300, 0],
        'link_budget_seconds' => [120, 1],
        'links_every_hours' => [24, 0],
        'history_days' => [90, 1],
    ];

    /**
     * @param list<Site> $sites
     * @param array<string, int> $limits
     */
    private function __construct(
        public readonly array $sites,
        private readonly array $limits,
        public readonly ?string $alertTo,
        public readonly ?string $alertFrom,
        public readonly int $confirmAfter,
        public readonly string $database,
        public readonly string $userAgent,
        public readonly ?string $caFile,
        public readonly bool $statusEnabled,
        public readonly string $statusTitle,
        public readonly bool $statusDetails,
        public readonly int $staleMinutes,
    ) {
    }

    public static function load(string $file): self
    {
        if (!is_file($file)) {
            throw new ConfigError('config file not found. Copy config.example.php to config.php and edit it.');
        }
        $data = require $file;
        if (!is_array($data)) {
            throw new ConfigError('config.php must return an array');
        }

        return self::fromArray($data, dirname($file));
    }

    /**
     * @param array<string, mixed> $data
     * @throws ConfigError
     */
    public static function fromArray(array $data, string $directory): self
    {
        self::known($data, [...array_keys(self::NUMBERS), 'sites', 'alerts', 'database', 'user_agent', 'ca_file', 'status_page'], 'option');

        $sites = [];
        $names = [];
        $entries = $data['sites'] ?? [];
        if (!is_array($entries) || $entries === []) {
            throw new ConfigError('"sites" must list at least one site');
        }
        foreach ($entries as $entry) {
            $site = Site::fromArray(is_string($entry) ? ['url' => $entry] : (array) $entry);
            // History is stored under the name, so two sites cannot share one.
            if (isset($names[$site->name])) {
                throw new ConfigError("two sites are named \"{$site->name}\"; give each one its own \"name\"");
            }
            $names[$site->name] = true;
            $sites[] = $site;
        }

        $limits = [];
        foreach (self::NUMBERS as $key => [$default, $minimum]) {
            $limits[$key] = self::number($data, $key, $default, $minimum);
        }

        $alerts = (array) ($data['alerts'] ?? []);
        self::known($alerts, ['to', 'from', 'confirm_after'], 'alerts option');
        foreach (['to', 'from'] as $key) {
            $address = $alerts[$key] ?? '';
            if ($address !== '' && !(is_string($address) && filter_var($address, FILTER_VALIDATE_EMAIL))) {
                throw new ConfigError("alerts \"$key\" is not an email address");
            }
        }

        $page = (array) ($data['status_page'] ?? []);
        self::known($page, ['enabled', 'title', 'show_details', 'stale_after_minutes'], 'status_page option');

        foreach (['enabled', 'show_details'] as $key) {
            // The text 'false' would otherwise switch the option on.
            if (isset($page[$key]) && !is_bool($page[$key])) {
                throw new ConfigError("status_page \"$key\" must be true or false");
            }
        }

        $userAgent = (string) ($data['user_agent'] ?? '');
        if ($userAgent === '') {
            $userAgent = self::defaultUserAgent();
        }
        if (preg_match('/[\x00-\x1F]/', $userAgent)) {
            throw new ConfigError('"user_agent" must be one line');
        }
        $caFile = (string) ($data['ca_file'] ?? '');
        if ($caFile !== '' && !is_file($caFile)) {
            throw new ConfigError('"ca_file" does not exist');
        }
        $database = (string) ($data['database'] ?? '');

        return new self(
            $sites,
            $limits,
            ($alerts['to'] ?? '') ?: null,
            ($alerts['from'] ?? '') ?: null,
            self::number($alerts, 'confirm_after', 2, 1),
            $database === '' ? "$directory/data/health.sqlite" : $database,
            $userAgent,
            $caFile === '' ? null : $caFile,
            $page['enabled'] ?? true,
            (string) ($page['title'] ?? 'Service status'),
            $page['show_details'] ?? false,
            self::number($page, 'stale_after_minutes', 30, 1),
        );
    }

    public static function defaultUserAgent(): string
    {
        return 'website-health-check/' . VERSION . ' (+https://github.com/malik7mb7/website-health-check)';
    }

    public function limit(string $name): int
    {
        return $this->limits[$name];
    }

    /**
     * @param array<mixed> $data
     * @param list<string> $allowed
     */
    private static function known(array $data, array $allowed, string $what): void
    {
        $unknown = array_diff(array_keys($data), $allowed);
        if ($unknown !== []) {
            throw new ConfigError("unknown $what: " . implode(', ', $unknown));
        }
    }

    /** @param array<mixed> $data */
    private static function number(array $data, string $key, int $default, int $minimum): int
    {
        $value = $data[$key] ?? $default;
        if (!is_int($value) || $value < $minimum) {
            throw new ConfigError("\"$key\" must be a whole number, $minimum or more");
        }

        return $value;
    }
}
