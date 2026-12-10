<?php

declare(strict_types=1);

namespace HealthCheck\Checks;

use HealthCheck\Net\Fetcher;
use HealthCheck\Net\Url;
use HealthCheck\Result;
use HealthCheck\Text;

/** Is the page there, how fast is it, and does it contain the expected text? */
final class HttpCheck
{
    public function __construct(private readonly Fetcher $fetcher, private readonly int $slowMs = 3000)
    {
    }

    public function run(Url $url, ?string $expectText = null): Result
    {
        $response = $this->fetcher->fetch($url);
        $data = ['status' => $response->status, 'ms' => $response->ms];
        if ($response->error !== null) {
            return new Result('http', Result::FAIL, Text::clean($response->error), $data);
        }
        $message = "HTTP {$response->status} in {$response->ms} ms";
        if ($response->url !== (string) $url) {
            $message .= " (after redirect to {$response->url})";
        }
        $message = Text::clean($message);
        // A redirect without a Location header leads nowhere.
        if ($response->status >= 300) {
            return new Result('http', Result::FAIL, $message, $data);
        }
        if ($expectText !== null && $expectText !== '' && !str_contains($response->body, $expectText)) {
            return new Result('http', Result::FAIL, "$message, but the expected text is missing", $data);
        }
        if ($response->ms > $this->slowMs) {
            return new Result('http', Result::WARN, "$message, slower than {$this->slowMs} ms", $data);
        }

        return new Result('http', Result::OK, $message, $data);
    }
}
