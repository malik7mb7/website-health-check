<?php

declare(strict_types=1);

namespace HealthCheck;

final class Text
{
    /** Text from remote servers goes to terminals, logs and emails: no control characters, bounded length. */
    public static function clean(string $text, int $max = 300): string
    {
        // Bytes that are not UTF-8 (a certificate name in Latin-1, say) become "?": a raw
        // 0x9B byte is a control sequence introducer on some terminals.
        $text = (string) preg_replace_callback(
            '/[\xC2-\xDF][\x80-\xBF]|\xE0[\xA0-\xBF][\x80-\xBF]|[\xE1-\xEC\xEE\xEF][\x80-\xBF]{2}|\xED[\x80-\x9F][\x80-\xBF]'
            . '|\xF0[\x90-\xBF][\x80-\xBF]{2}|[\xF1-\xF3][\x80-\xBF]{3}|\xF4[\x80-\x8F][\x80-\xBF]{2}|([\x80-\xFF])/',
            static fn (array $m): string => isset($m[1]) ? '?' : $m[0],
            $text
        );
        // C0 and C1 control characters: escape sequences, bells, terminal title changes.
        $text = (string) preg_replace('/[\x00-\x1F\x7F]+|[\x{80}-\x{9F}]+/u', ' ', $text);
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
