<?php

declare(strict_types=1);

namespace HealthCheck;

const VERSION = '0.1.0';

// No Composer needed on the host: HealthCheck\Net\Guard lives in src/Net/Guard.php.
spl_autoload_register(static function (string $class): void {
    if (!str_starts_with($class, __NAMESPACE__ . '\\')) {
        return;
    }
    $file = __DIR__ . '/' . str_replace('\\', '/', substr($class, strlen(__NAMESPACE__) + 1)) . '.php';
    if (is_file($file)) {
        require $file;
    }
});
