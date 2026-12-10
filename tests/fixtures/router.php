<?php

// The local website the tests crawl, served by: php -S 127.0.0.1:PORT tests/fixtures/router.php

declare(strict_types=1);

$path = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);
switch ($path) {
    case '/':
        echo '<!doctype html><title>Fixture</title><a href="/ok">ok</a> <a href="/missing">missing</a> <a href="/moved">moved</a>';
        break;
    case '/ok':
        echo 'fine';
        break;
    case '/moved':
        header('Location: /ok', true, 301);
        break;
    case '/agent':
        echo $_SERVER['HTTP_USER_AGENT'] ?? '';
        break;
    case '/big':
        echo str_repeat('x', 3_000_000);
        break;
    case '/slow':
        sleep(3);
        echo 'late';
        break;
    default:
        http_response_code(404);
        echo 'not found';
}
