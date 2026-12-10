<?php

declare(strict_types=1);

namespace HealthCheck;

/** Sends through PHP's mail(), which shared hosting provides. */
final class PhpMailFunction implements Mailer
{
    public function send(string $to, ?string $from, string $subject, string $body): bool
    {
        $headers = [
            'MIME-Version' => '1.0',
            'Content-Type' => 'text/plain; charset=UTF-8',
            'Content-Transfer-Encoding' => 'quoted-printable',
            'Auto-Submitted' => 'auto-generated',
        ];
        if ($from !== null) {
            $headers['From'] = $from;
        }

        return mail($to, self::encodeHeader($subject), self::encodeBody($body), $headers);
    }

    /** Long lines (encoded URLs) are folded: mail servers reject lines over 998 characters. */
    public static function encodeBody(string $body): string
    {
        return quoted_printable_encode((string) preg_replace('/\r?\n/', "\r\n", $body));
    }

    /** Header text on one line; non-ASCII (Arabic site names) as RFC 2047 encoded words. */
    public static function encodeHeader(string $text): string
    {
        $text = Text::clean($text, 200);
        if (!preg_match('/[^\x20-\x7E]/', $text)) {
            return $text;
        }
        // Encoded words are limited in length and must not split a character.
        preg_match_all('/.{1,10}/su', $text, $chunks);

        return implode("\r\n ", array_map(
            static fn (string $chunk): string => '=?UTF-8?B?' . base64_encode($chunk) . '?=',
            $chunks[0]
        ));
    }
}
