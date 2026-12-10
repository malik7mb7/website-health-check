<?php

declare(strict_types=1);

namespace HealthCheck\Net;

final class StreamCertSource implements CertSource
{
    public function __construct(private readonly int $timeout = 10, private readonly ?string $caFile = null)
    {
    }

    public function certificate(string $host, string $ip, int $port): array
    {
        [$cert, $error] = $this->connect($host, $ip, $port, true);
        if ($cert === null) {
            // Read it again without verification, only to say what is wrong with it.
            [$cert] = $this->connect($host, $ip, $port, false);
            if ($cert === null) {
                throw new \RuntimeException($error ?? 'TLS connection failed');
            }
            $error ??= 'the certificate is not trusted';
        } else {
            $error = null;
        }
        $info = openssl_x509_parse($cert);
        if ($info === false) {
            throw new \RuntimeException('the certificate could not be parsed');
        }
        $issuer = $info['issuer']['O'] ?? $info['issuer']['CN'] ?? '';

        return [
            'expires' => (int) $info['validTo_time_t'],
            'issuer' => is_array($issuer) ? implode(', ', $issuer) : (string) $issuer,
            'error' => $error,
        ];
    }

    /** @return array{0: ?\OpenSSLCertificate, 1: ?string} */
    private function connect(string $host, string $ip, int $port, bool $verify): array
    {
        $ssl = [
            'capture_peer_cert' => true,
            'verify_peer' => $verify,
            'verify_peer_name' => $verify,
            'peer_name' => $host,
            'SNI_enabled' => true,
        ];
        if ($this->caFile !== null) {
            $ssl['cafile'] = $this->caFile;
        }
        $warnings = [];
        set_error_handler(static function (int $level, string $message) use (&$warnings): bool {
            $warnings[] = $message;

            return true;
        });
        try {
            $address = str_contains($ip, ':') ? "[$ip]" : $ip;
            $stream = stream_socket_client(
                "ssl://$address:$port",
                $errno,
                $errstr,
                $this->timeout,
                STREAM_CLIENT_CONNECT,
                stream_context_create(['ssl' => $ssl])
            );
        } finally {
            restore_error_handler();
        }
        if ($stream === false) {
            // The first warning names the real reason; later ones only say the connection failed.
            $reason = (string) ($warnings[0] ?? ($errstr ?: 'TLS connection failed'));
            $reason = (string) preg_replace('/^stream_socket_client\(\):\s*|\s+(?=\s)/', '', $reason);

            return [null, trim($reason)];
        }
        $cert = stream_context_get_params($stream)['options']['ssl']['peer_certificate'] ?? null;
        fclose($stream);

        return [$cert, null];
    }
}
