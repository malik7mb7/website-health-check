<?php

declare(strict_types=1);

namespace HealthCheck;

/**
 * The status page, built only from stored results. It reads nothing from the
 * request and opens no connection, so a visitor cannot make the server do either.
 */
final class StatusPage
{
    private const DAYS = 30;
    private const LABELS = [Result::OK => 'OK', Result::WARN => 'Warning', Result::FAIL => 'Failing', Result::UNKNOWN => 'Unknown'];

    public static function render(Config $config, ?Store $store, ?int $now = null): string
    {
        $now ??= time();
        $title = self::escape($config->statusTitle);
        $lastRun = $store?->lastRun();
        $body = '';
        if ($lastRun === null) {
            $body .= '<p class="notice">No results yet. Run the cron job once.</p>';
        } else {
            if ($now - $lastRun > $config->staleMinutes * 60) {
                $body .= '<p class="notice">These results are old: the checks have not run recently.</p>';
            }
            foreach ($config->sites as $site) {
                $body .= self::site($config, $store, $site, $now);
            }
            $body .= '<footer>Last checked ' . gmdate('Y-m-d H:i', $lastRun) . ' UTC</footer>';
        }

        return <<<HTML
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>$title</title>
<style>
:root{color-scheme:light dark}
body{font:16px/1.5 system-ui,sans-serif;max-width:44rem;margin:0 auto;padding:1rem}
section{border:1px solid #8884;border-radius:.5rem;padding:0 1rem 1rem;margin:1rem 0}
h2{font-size:1.1rem;display:flex;justify-content:space-between;gap:1rem;flex-wrap:wrap}
.badge{border-radius:1rem;padding:0 .6rem;font-size:.85rem;color:#fff;white-space:nowrap}
.ok{background:#1a7f37}.warn{background:#8a5d00}.fail{background:#c62828}.unknown,.none{background:#767676}
.days{display:flex;gap:2px;height:1.75rem}
.days>span{flex:1;border-radius:2px}
.sr{position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%);white-space:nowrap}
ul{list-style:none;padding:0}
li{margin:.3rem 0;overflow-wrap:anywhere}
.notice{border:1px solid #8a5d00;border-radius:.5rem;padding:.5rem 1rem}
small,footer{opacity:.75}
</style>
</head>
<body>
<h1>$title</h1>
$body
</body>
</html>

HTML;
    }

    private static function site(Config $config, Store $store, Site $site, int $now): string
    {
        $sample = $store->latestSample($site->name);
        $state = $sample === null ? ['none', 'No data'] : ($sample['up'] ? ['ok', 'Up'] : ['fail', 'Down']);
        $html = '<section><h2><bdi>' . self::escape($site->name) . '</bdi> ' . self::badge(...$state) . '</h2>';

        $uptime = [];
        foreach (['24 hours' => 1, '7 days' => 7, '30 days' => self::DAYS] as $label => $days) {
            $share = $store->uptime($site->name, $now - $days * 86400);
            if ($share !== null) {
                $uptime[] = "$label: " . self::percent($share);
            }
        }
        if ($sample !== null) {
            $uptime[] = "response: {$sample['ms']} ms";
        }
        $html .= '<p><small>' . implode(' · ', $uptime) . '</small></p>';

        $byDay = $store->days($site->name, $now - self::DAYS * 86400);
        // Colour alone does not tell a screen reader anything: every day also carries its text.
        $html .= '<div class="days"><span class="sr">Uptime per day, last ' . self::DAYS . ' days:</span>';
        for ($i = self::DAYS - 1; $i >= 0; $i--) {
            $day = gmdate('Y-m-d', $now - $i * 86400);
            $share = $byDay[$day] ?? null;
            $class = $share === null ? 'none' : ($share >= 99.9 ? 'ok' : ($share >= 95 ? 'warn' : 'fail'));
            $text = $day . ': ' . ($share === null ? 'no data' : self::percent($share));
            $html .= '<span class="' . $class . '" title="' . $text . '"><span class="sr">' . $text . '</span></span>';
        }
        $html .= '</div><ul>';

        $order = array_flip(Monitor::checkNames($site));
        $checks = $store->checks($site->name);
        usort($checks, static fn (array $a, array $b): int => ($order[$a['name']] ?? 99) <=> ($order[$b['name']] ?? 99));
        foreach ($checks as $check) {
            // The selector in "dkim:name" is a detail like any other.
            $name = $config->statusDetails ? $check['name'] : explode(':', $check['name'])[0];
            $status = isset(self::LABELS[$check['status']]) ? $check['status'] : Result::UNKNOWN;
            $html .= '<li>' . self::badge($status, self::LABELS[$status]) . ' ' . self::escape(strtoupper($name));
            if ($config->statusDetails) {
                $html .= ' <small dir="auto">' . self::escape($check['message']) . '</small>';
            }
            $html .= '</li>';
        }

        return $html . '</ul></section>';
    }

    private static function badge(string $class, string $text): string
    {
        return '<span class="badge ' . $class . '">' . $text . '</span>';
    }

    private static function percent(float $share): string
    {
        // Never round a day with an outage up to 100%.
        return ($share < 100 ? number_format(min($share, 99.99), 2) : '100') . '%';
    }

    private static function escape(string $text): string
    {
        return htmlspecialchars($text, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    }
}
