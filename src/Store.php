<?php

declare(strict_types=1);

namespace HealthCheck;

/** Everything that is kept, in one SQLite file. */
final class Store
{
    private function __construct(private readonly \PDO $db)
    {
    }

    /** Open for writing, creating the folder, the file and the tables when needed. */
    public static function open(string $file): self
    {
        $directory = dirname($file);
        if ($file !== ':memory:' && !is_dir($directory) && !mkdir($directory, 0700, true) && !is_dir($directory)) {
            throw new \RuntimeException("cannot create the folder $directory");
        }
        $store = new self(self::connect($file, []));
        $store->db->exec('CREATE TABLE IF NOT EXISTS samples (site TEXT NOT NULL, at INTEGER NOT NULL, up INTEGER NOT NULL, ms INTEGER NOT NULL)');
        $store->db->exec('CREATE INDEX IF NOT EXISTS samples_site_at ON samples (site, at)');
        $store->db->exec('CREATE TABLE IF NOT EXISTS state (site TEXT NOT NULL, name TEXT NOT NULL, status TEXT NOT NULL,
            message TEXT NOT NULL, checked_at INTEGER NOT NULL, alerted TEXT, pending TEXT, pending_count INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (site, name))');
        $store->db->exec('CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)');

        return $store;
    }

    /** For the status page: it can read the data and nothing else. */
    public static function openReadOnly(string $file): self
    {
        // PHP 8.4 moved these to Pdo\Sqlite, and 8.5 deprecates the old names.
        $modern = defined('Pdo\Sqlite::ATTR_OPEN_FLAGS');
        $flags = $modern ? constant('Pdo\Sqlite::ATTR_OPEN_FLAGS') : constant('PDO::SQLITE_ATTR_OPEN_FLAGS');
        $readOnly = $modern ? constant('Pdo\Sqlite::OPEN_READONLY') : constant('PDO::SQLITE_OPEN_READONLY');

        return new self(self::connect($file, [$flags => $readOnly]));
    }

    /** @param array<int, int> $options */
    private static function connect(string $file, array $options): \PDO
    {
        return new \PDO("sqlite:$file", null, null, $options + [
            \PDO::ATTR_ERRMODE => \PDO::ERRMODE_EXCEPTION,
            \PDO::ATTR_DEFAULT_FETCH_MODE => \PDO::FETCH_ASSOC,
            \PDO::ATTR_TIMEOUT => 5,
        ]);
    }

    public function addSample(string $site, int $at, bool $up, int $ms): void
    {
        $this->run('INSERT INTO samples (site, at, up, ms) VALUES (?, ?, ?, ?)', [$site, $at, (int) $up, $ms]);
    }

    /** @return array{status: string, message: string, checked_at: int, alerted: ?string, pending: ?string, pending_count: int}|null */
    public function state(string $site, string $name): ?array
    {
        $row = $this->run(
            'SELECT status, message, checked_at, alerted, pending, pending_count FROM state WHERE site = ? AND name = ?',
            [$site, $name]
        )->fetch();

        if ($row === false) {
            return null;
        }

        return ['checked_at' => (int) $row['checked_at'], 'pending_count' => (int) $row['pending_count']] + $row;
    }

    public function saveState(string $site, Result $result, int $at, ?string $alerted, ?string $pending, int $count): void
    {
        $this->run(
            'REPLACE INTO state (site, name, status, message, checked_at, alerted, pending, pending_count) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
            [$site, $result->check, $result->status, $result->message, $at, $alerted, $pending, $count]
        );
    }

    /** The change has been reported: remember it so it is not reported again. */
    public function markAlerted(string $site, string $name, string $status): void
    {
        $this->run('UPDATE state SET alerted = ?, pending = NULL, pending_count = 0 WHERE site = ? AND name = ?', [$status, $site, $name]);
    }

    /**
     * Forget sites and checks that are no longer configured.
     *
     * @param array<string, list<string>> $checks site name => check names
     */
    public function prune(array $checks, int $oldestSample): void
    {
        foreach ($this->run('SELECT site, name FROM state', [])->fetchAll() as $row) {
            if (!in_array($row['name'], $checks[$row['site']] ?? [], true)) {
                $this->run('DELETE FROM state WHERE site = ? AND name = ?', [$row['site'], $row['name']]);
            }
        }
        foreach ($this->run('SELECT DISTINCT site FROM samples', [])->fetchAll() as $row) {
            if (!isset($checks[$row['site']])) {
                $this->run('DELETE FROM samples WHERE site = ?', [$row['site']]);
            }
        }
        $this->run('DELETE FROM samples WHERE at < ?', [$oldestSample]);
    }

    /** @return list<array{name: string, status: string, message: string, checked_at: int}> */
    public function checks(string $site): array
    {
        return array_map(
            static fn (array $r): array => ['checked_at' => (int) $r['checked_at']] + $r,
            $this->run('SELECT name, status, message, checked_at FROM state WHERE site = ? ORDER BY rowid', [$site])->fetchAll()
        );
    }

    /** Share of successful samples since a time, in percent. Null when there are none. */
    public function uptime(string $site, int $since): ?float
    {
        $row = $this->run('SELECT AVG(up) AS share FROM samples WHERE site = ? AND at >= ?', [$site, $since])->fetch();

        return $row['share'] === null ? null : 100 * (float) $row['share'];
    }

    /** @return array<string, float> UTC day => uptime percent */
    public function days(string $site, int $since): array
    {
        $days = [];
        $rows = $this->run(
            "SELECT date(at, 'unixepoch') AS day, AVG(up) AS share FROM samples WHERE site = ? AND at >= ? GROUP BY day",
            [$site, $since]
        );
        foreach ($rows->fetchAll() as $row) {
            $days[$row['day']] = 100 * (float) $row['share'];
        }

        return $days;
    }

    /** @return array{up: bool, ms: int}|null */
    public function latestSample(string $site): ?array
    {
        $row = $this->run('SELECT up, ms FROM samples WHERE site = ? ORDER BY at DESC, rowid DESC LIMIT 1', [$site])->fetch();

        return $row === false ? null : ['up' => (bool) $row['up'], 'ms' => (int) $row['ms']];
    }

    public function setLastRun(int $at): void
    {
        $this->run("REPLACE INTO meta (key, value) VALUES ('last_run', ?)", [(string) $at]);
    }

    public function lastRun(): ?int
    {
        $row = $this->run("SELECT value FROM meta WHERE key = 'last_run'", [])->fetch();

        return $row === false ? null : (int) $row['value'];
    }

    /** @param list<int|string|null> $values */
    private function run(string $sql, array $values): \PDOStatement
    {
        $statement = $this->db->prepare($sql);
        $statement->execute($values);

        return $statement;
    }
}
