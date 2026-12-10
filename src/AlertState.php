<?php

declare(strict_types=1);

namespace HealthCheck;

/**
 * Decides when a change is worth an email. A new status must be seen several
 * runs in a row, so one slow answer or lost packet does not send mail.
 */
final class AlertState
{
    /**
     * @param array{alerted: ?string, pending: ?string, pending_count: int}|null $previous
     * @return array{alerted: ?string, pending: ?string, count: int, change: ?array{from: string, to: string}}
     */
    public static function next(?array $previous, string $status, int $confirmAfter): array
    {
        $alerted = $previous['alerted'] ?? null;
        $pending = $previous['pending'] ?? null;
        $count = $previous['pending_count'] ?? 0;

        // "Could not check" says nothing about the site.
        if ($status === Result::UNKNOWN) {
            return ['alerted' => $alerted, 'pending' => $pending, 'count' => $count, 'change' => null];
        }
        // A first good result is the starting point and is not news.
        if ($status === $alerted || ($alerted === null && $status === Result::OK)) {
            return ['alerted' => $status, 'pending' => null, 'count' => 0, 'change' => null];
        }
        // Runs in a row that differ from what was last reported: a site that swings between
        // "warn" and "fail" is not fine either. The latest status is the one reported.
        $count = $pending === null ? 1 : $count + 1;
        $change = $count >= $confirmAfter ? ['from' => $alerted ?? Result::OK, 'to' => $status] : null;

        return ['alerted' => $alerted, 'pending' => $status, 'count' => $count, 'change' => $change];
    }
}
