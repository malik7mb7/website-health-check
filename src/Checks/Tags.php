<?php

declare(strict_types=1);

namespace HealthCheck\Checks;

/** The "name=value; name=value" lists used by DKIM and DMARC records. */
final class Tags
{
    /**
     * @return array<string, string>|null tags in record order, or null when a tag appears twice
     */
    public static function parse(string $record): ?array
    {
        $tags = [];
        foreach (explode(';', $record) as $pair) {
            if (!str_contains($pair, '=')) {
                continue;
            }
            [$name, $value] = explode('=', $pair, 2);
            $name = trim($name);
            if (isset($tags[$name])) {
                return null;
            }
            $tags[$name] = trim($value);
        }

        return $tags;
    }
}
