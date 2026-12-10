<?php

// A TLS server for the certificate test: php tls-server.php PORT certificate.pem

declare(strict_types=1);

[, $port, $certificate] = $argv;
$server = stream_socket_server(
    "ssl://127.0.0.1:$port",
    $errno,
    $errstr,
    STREAM_SERVER_BIND | STREAM_SERVER_LISTEN,
    stream_context_create(['ssl' => ['local_cert' => $certificate]])
);
if ($server === false) {
    fwrite(STDERR, $errstr);
    exit(1);
}
echo "ready\n";
// A client that refuses the certificate makes accept() fail, which is expected.
for ($i = 0; $i < 20; $i++) {
    $client = @stream_socket_accept($server, 20);
    if ($client !== false) {
        usleep(100_000);
        fclose($client);
    }
}
