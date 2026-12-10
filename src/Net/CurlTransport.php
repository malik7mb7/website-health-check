<?php

declare(strict_types=1);

namespace HealthCheck\Net;

final class CurlTransport implements Transport
{
    public function __construct(
        private readonly string $userAgent,
        private readonly int $timeout = 10,
        private readonly ?string $caFile = null,
        private readonly int $maxBytes = 1_048_576,
    ) {
    }

    public function send(Url $url, array $ips, string $method): Response
    {
        $body = '';
        $location = null;
        $full = false;
        $curl = curl_init();
        $options = [
            CURLOPT_URL => (string) $url,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_PROTOCOLS => CURLPROTO_HTTP | CURLPROTO_HTTPS,
            // A proxy from the environment would resolve the name itself and skip the pinned addresses.
            CURLOPT_PROXY => '',
            CURLOPT_CONNECTTIMEOUT => $this->timeout,
            CURLOPT_TIMEOUT => $this->timeout,
            CURLOPT_USERAGENT => $this->userAgent,
            CURLOPT_HTTPHEADER => ['Accept: text/html,application/xhtml+xml,*/*;q=0.8'],
            CURLOPT_NOBODY => $method === 'HEAD',
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_HEADERFUNCTION => static function ($handle, string $line) use (&$location): int {
                if (stripos($line, 'location:') === 0) {
                    $location = trim(substr($line, 9));
                }

                return strlen($line);
            },
            CURLOPT_WRITEFUNCTION => function ($handle, string $chunk) use (&$body, &$full): int {
                $body .= substr($chunk, 0, $this->maxBytes - strlen($body));
                if (strlen($body) >= $this->maxBytes) {
                    $full = true;

                    return -1; // enough has been read: stop the download
                }

                return strlen($chunk);
            },
        ];
        if (!$url->isIp()) {
            // libcurl before 7.59 takes one address only, and would drop a longer entry.
            $pinned = curl_version()['version_number'] >= 0x073B00 ? $ips : [$ips[0]];
            $options[CURLOPT_RESOLVE] = [$url->host . ':' . $url->port . ':' . implode(',', $pinned)];
        }
        if ($this->caFile !== null) {
            $options[CURLOPT_CAINFO] = $this->caFile;
        }
        curl_setopt_array($curl, $options);
        $started = hrtime(true);
        $done = curl_exec($curl);
        $ms = (int) round((hrtime(true) - $started) / 1_000_000);
        $status = (int) curl_getinfo($curl, CURLINFO_RESPONSE_CODE);
        $error = curl_error($curl);
        $type = (string) curl_getinfo($curl, CURLINFO_CONTENT_TYPE);
        // No curl_close(): the handle is freed when it goes out of scope.
        unset($curl);

        if (($done === false && !$full) || $status === 0) {
            return new Response(0, (string) $url, ms: $ms, error: $error ?: 'no response', errorKind: 'network');
        }

        return new Response($status, (string) $url, $body, $type, $location, $ms);
    }
}
