<?php

declare(strict_types=1);

namespace HealthCheck\Net;

/** DNS through dns_get_record(), which uses the resolver of the server. */
final class SystemResolver implements Resolver
{
    private const TYPES = ['A' => DNS_A, 'AAAA' => DNS_AAAA, 'MX' => DNS_MX, 'NS' => DNS_NS, 'TXT' => DNS_TXT];

    public function lookup(string $name, string $type): ?array
    {
        set_error_handler(static fn (): bool => true);
        try {
            $records = dns_get_record($name, self::TYPES[$type]);
        } finally {
            restore_error_handler();
        }

        return $records === false ? null : self::values($records, $type);
    }

    /**
     * @param array<int, array<string, mixed>> $records
     * @return list<string>
     */
    public static function values(array $records, string $type): array
    {
        $values = [];
        foreach ($records as $record) {
            if (($record['type'] ?? null) !== $type) {
                continue;
            }
            $values[] = match ($type) {
                'A' => (string) $record['ip'],
                'AAAA' => (string) $record['ipv6'],
                'MX' => $record['pri'] . ' ' . ($record['target'] === '' ? '.' : $record['target']),
                'NS' => (string) $record['target'],
                // A long TXT record arrives in pieces, which are joined without spaces.
                'TXT' => isset($record['entries']) ? implode('', $record['entries']) : (string) $record['txt'],
                default => '',
            };
        }

        return $values;
    }
}
