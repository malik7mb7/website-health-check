<?php

declare(strict_types=1);

// The folder that holds src/ and config.php. If you copy this file into public_html,
// change this line, for example: $app = '/home/youraccount/website-health-check';
$app = dirname(__DIR__);

ini_set('display_errors', '0');
header('Content-Type: text/html; charset=UTF-8');
header("Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'");
header('X-Content-Type-Options: nosniff');
header('Referrer-Policy: no-referrer');
header('X-Robots-Tag: noindex');

try {
    require $app . '/src/bootstrap.php';
    $config = HealthCheck\Config::load(getenv('HEALTHCHECK_CONFIG') ?: $app . '/config.php');
    if (!$config->statusEnabled) {
        http_response_code(404);
        exit('Not found.');
    }
    $store = is_file($config->database) ? HealthCheck\Store::openReadOnly($config->database) : null;
    echo HealthCheck\StatusPage::render($config, $store);
} catch (Throwable $e) {
    // The reason goes to the server's error log, never to the visitor.
    error_log('website-health-check status page: ' . $e->getMessage());
    http_response_code(503);
    echo 'The status page is not available.';
}
