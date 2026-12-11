<?php

declare(strict_types=1);

namespace HealthCheck\Checks;

use HealthCheck\Net\Fetcher;
use HealthCheck\Net\Response;
use HealthCheck\Net\Url;
use HealthCheck\Result;
use HealthCheck\Text;

/**
 * Broken links on the first pages of a site. Deliberately small: a handful of
 * pages, a cap on links, a pause between requests and an overall time budget.
 */
final class LinkCheck
{
    /** The server answers but will not show the page to a script: not evidence of a broken link. */
    private const RESTRICTED = [401, 403, 429, 999];

    /** @var (callable(int): void) */
    private $sleep;

    public function __construct(
        private readonly Fetcher $fetcher,
        private readonly int $maxPages = 5,
        private readonly int $maxLinks = 50,
        private readonly int $delayMs = 300,
        private readonly int $budgetSeconds = 120,
        ?callable $sleep = null,
    ) {
        $this->sleep = $sleep ?? static fn (int $ms) => usleep($ms * 1000);
    }

    public function run(Url $start): Result
    {
        $deadline = time() + $this->budgetSeconds;
        $queue = [(string) $start => $start];
        $seen = [(string) $start => true];
        $links = []; // target => [Url, page it was first found on]
        $responses = [];
        $pages = 0;
        $fetched = 0;
        $cut = false;
        $site = $start; // where the start page really is, after redirects

        // Fetches are capped too: a page may link to many files that are not HTML.
        while ($queue !== [] && $pages < $this->maxPages && $fetched < $this->maxPages * 3 && time() < $deadline) {
            $url = array_shift($queue);
            $response = $this->request($url, 'GET', $start);
            $responses[(string) $url] = $response;
            $fetched++;
            if ($response->error !== null || $response->status >= 400) {
                if ($fetched === 1) {
                    return new Result('links', Result::UNKNOWN, 'the start page cannot be read, so links were not checked');
                }
                continue;
            }
            $final = Url::parse($response->url) ?? $url;
            if ($fetched === 1) {
                $site = $final;
            }
            if ($final->host !== $site->host || !self::isHtml($response->contentType)) {
                continue;
            }
            $pages++;
            foreach ($this->extract($final, $response->body) as [$target, $isPage]) {
                $key = (string) $target;
                if ($key !== (string) $url && $key !== (string) $final) {
                    $links[$key] ??= [$target, (string) $final];
                }
                if ($isPage && $target->host === $site->host && !isset($seen[$key])) {
                    $seen[$key] = true;
                    $queue[$key] = $target;
                }
            }
        }

        $broken = [];
        $checked = 0;
        $skipped = 0;
        foreach ($links as $key => [$target, $page]) {
            if ($checked + $skipped >= $this->maxLinks || time() >= $deadline) {
                $cut = true;
                break;
            }
            $response = $responses[$key] ?? null;
            if ($response === null) {
                $response = $this->request($target, 'HEAD', $start);
                // Many servers answer HEAD wrongly or not at all: confirm a failure with GET.
                if ($response->status >= 400 || $response->errorKind === 'network') {
                    $response = $this->request($target, 'GET', $start);
                }
            }
            if ($response->errorKind === 'unsafe' || in_array($response->status, self::RESTRICTED, true)) {
                $skipped++;
                continue;
            }
            $checked++;
            if ($response->error !== null || $response->status >= 400) {
                $broken[] = [
                    'url' => Text::clean($key, 200),
                    'status' => $response->status,
                    'error' => $response->error === null ? null : Text::clean($response->error, 150),
                    'page' => Text::clean($page, 200),
                ];
            }
        }

        $summary = $checked . ($checked === 1 ? ' link' : ' links') . " on $pages " . ($pages === 1 ? 'page' : 'pages') . ' checked';
        if ($skipped > 0) {
            $summary .= ", $skipped not checked (restricted or private)";
        }
        if ($cut) {
            $summary .= ', limit reached';
        }
        $data = ['pages' => $pages, 'checked' => $checked, 'skipped' => $skipped, 'broken' => $broken];
        if ($broken === []) {
            return new Result('links', Result::OK, "$summary, none broken", $data);
        }
        $first = array_map(
            static fn (array $b): string => $b['url'] . ' (' . ($b['status'] ?: 'no response') . ')',
            array_slice($broken, 0, 5)
        );

        return new Result('links', Result::WARN, Text::clean(count($broken) . " broken, $summary: " . implode(', ', $first), 1000), $data);
    }

    private function request(Url $url, string $method, Url $home): Response
    {
        if ($this->delayMs > 0) {
            ($this->sleep)($this->delayMs);
        }

        return $this->fetcher->fetch($url, $method, $home);
    }

    private static function isHtml(string $contentType): bool
    {
        return $contentType === '' || stripos($contentType, 'html') !== false;
    }

    /** @return list<array{0: Url, 1: bool}> each link, and whether it may be a page to crawl */
    private function extract(Url $page, string $html): array
    {
        if (trim($html) === '') {
            return [];
        }
        $document = new \DOMDocument();
        $previous = libxml_use_internal_errors(true);
        // The XML declaration makes libxml read UTF-8 (Arabic paths) instead of Latin-1.
        $document->loadHTML('<?xml encoding="UTF-8">' . $html, LIBXML_NONET);
        libxml_clear_errors();
        libxml_use_internal_errors($previous);

        $base = $page;
        foreach ($document->getElementsByTagName('base') as $element) {
            $base = $page->resolve($element->getAttribute('href')) ?? $page;
            break;
        }
        $links = [];
        foreach (['a' => 'href', 'area' => 'href', 'link' => 'href', 'img' => 'src', 'script' => 'src', 'iframe' => 'src'] as $tag => $attribute) {
            foreach ($document->getElementsByTagName($tag) as $element) {
                $value = trim($element->getAttribute($attribute));
                if ($value === '' || $value[0] === '#') {
                    continue;
                }
                // preconnect, dns-prefetch and similar <link> hints are not pages or files.
                if ($tag === 'link' && !preg_match('/\b(stylesheet|icon|manifest)\b/i', $element->getAttribute('rel'))) {
                    continue;
                }
                $target = $base->resolve($value);
                if ($target !== null) {
                    $links[] = [$target, $tag === 'a' || $tag === 'area'];
                }
            }
        }

        return $links;
    }
}
