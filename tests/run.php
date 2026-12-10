<?php

// A small test runner, so the project needs nothing installed: php tests/run.php [filter]
// Every test is offline: fake DNS, fake HTTP, or servers on 127.0.0.1.

declare(strict_types=1);

error_reporting(E_ALL);
set_error_handler(static function (int $level, string $message, string $file, int $line): bool {
    if (!(error_reporting() & $level)) {
        return false;
    }
    throw new ErrorException($message, 0, $level, $file, $line);
});

require __DIR__ . '/../src/bootstrap.php';
require __DIR__ . '/support.php';

foreach (glob(__DIR__ . '/*_test.php') ?: [] as $file) {
    require $file;
}

$filter = $argv[1] ?? '';
$passed = $failed = $skipped = 0;
foreach (Tests::$all as $name => $test) {
    if ($filter !== '' && stripos($name, $filter) === false) {
        continue;
    }
    try {
        $test();
        $passed++;
    } catch (Skipped $e) {
        $skipped++;
        echo "SKIP  $name: {$e->getMessage()}\n";
    } catch (Throwable $e) {
        $failed++;
        echo "FAIL  $name\n      {$e->getMessage()}\n      at " . basename($e->getFile()) . ':' . $e->getLine() . "\n";
    }
}
echo "$passed passed, $failed failed, $skipped skipped\n";
exit($failed === 0 && $passed > 0 ? 0 : 1);
