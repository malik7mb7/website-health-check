<?php

declare(strict_types=1);

namespace HealthCheck;

final class Text
{
    /** Text from remote servers goes to terminals, logs and emails: no control characters, bounded length. */
    public static function clean(string $text, int $max = 300): string
    {
        $text = (string) preg_replace('/[\x00-\x1F\x7F]+/', ' ', $text);
        // Bidirectional override characters can disguise what a URL really says.
        $text = str_replace(
            ["\u{202A}", "\u{202B}", "\u{202C}", "\u{202D}", "\u{202E}", "\u{2066}", "\u{2067}", "\u{2068}", "\u{2069}"],
            '',
            $text
        );
        if (strlen($text) <= $max) {
            return $text;
        }
        // Do not cut a UTF-8 character in half.
        $cut = $max;
        while ($cut > 0 && (ord($text[$cut]) & 0xC0) === 0x80) {
            $cut--;
        }

        return substr($text, 0, $cut) . '...';
    }
}
