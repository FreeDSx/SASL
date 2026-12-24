<?php

declare(strict_types=1);

/**
 * This file is part of the FreeDSx SASL package.
 *
 * (c) Chad Sikorra <Chad.Sikorra@gmail.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Tests\Unit\FreeDSx\Sasl;

use FreeDSx\Sasl\Exception\SaslException;
use FreeDSx\Sasl\SaslPrep;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class SaslPrepTest extends TestCase
{
    #[DataProvider('mappingCases')]
    public function testPrepare(
        string $input,
        string $expected,
        string $message,
    ): void {
        self::assertSame(
            $expected,
            SaslPrep::prepare($input),
            $message,
        );
    }

    #[DataProvider('prohibitedCases')]
    public function testPrepareThrowsOnProhibitedCharacter(string $input): void
    {
        $this->expectException(SaslException::class);

        SaslPrep::prepare($input);
    }

    public function testPrepareNamesTheRequiredPcreVersionWhenTheBidirectionalCheckCannotRun(): void
    {
        ini_set('pcre.jit', '0');
        ini_set('pcre.backtrack_limit', '50');

        try {
            $this->expectException(SaslException::class);
            $this->expectExceptionMessage('require PCRE2 10.40 or newer');

            SaslPrep::prepare(str_repeat("\u{0627}1", 1000) . "\u{0627}");
        } finally {
            ini_restore('pcre.jit');
            ini_restore('pcre.backtrack_limit');
        }
    }

    /**
     * @return array<int, array{string, string, string}>
     */
    public static function mappingCases(): array
    {
        return [
            ['user', 'user', 'ASCII string is returned unchanged'],
            ['hello world', 'hello world', 'ASCII string with space is returned unchanged'],

            // RFC 3454 Table B.1 — map to nothing
            ["pass\u{00AD}word", 'password', 'soft hyphen (U+00AD) is removed'],
            ["pass\u{200B}word", 'password', 'zero width space (U+200B) is removed'],
            ["pass\u{FE0F}word", 'password', 'variation selector-16 (U+FE0F) is removed'],
            ["\u{FEFF}password", 'password', 'byte order mark (U+FEFF) is removed'],
            ["p\u{00AD}a\u{034F}s\u{2060}s", 'pass', 'multiple map-to-nothing characters are all removed'],

            // RFC 3454 Table C.1.2 — map to ASCII space
            ["hello\u{00A0}world", 'hello world', 'no-break space (U+00A0) is mapped to ASCII space'],
            ["hello\u{3000}world", 'hello world', 'ideographic space (U+3000) is mapped to ASCII space'],
            ["hello\u{2000}world", 'hello world', 'en quad (U+2000) is mapped to ASCII space'],

            // RFC 3454 section 7 NFKC normalization, the first two from the RFC 4013 section 3 examples
            ["\u{00AA}", 'a', 'feminine ordinal indicator (U+00AA) is normalized to "a"'],
            ["\u{2168}", 'IX', 'roman numeral nine (U+2168) is normalized to "IX"'],
            ["cafe\u{0301}", "caf\u{00E9}", 'a decomposed accent is composed'],
            ["\u{FF50}\u{FF41}\u{FF53}\u{FF53}", 'pass', 'fullwidth letters are normalized to ASCII'],

            // RFC 3454 section 6 — bidirectional strings
            ["\u{0627}1\u{0628}", "\u{0627}1\u{0628}", 'a digit between right-to-left characters is allowed'],
            ["\u{05D0}", "\u{05D0}", 'a single right-to-left character is allowed'],
        ];
    }

    /**
     * @return array<string, array{string}>
     */
    public static function prohibitedCases(): array
    {
        return [
            // C.2.1 — ASCII control characters
            'null byte (U+0000)' => ["pass\x00word"],
            'unit separator (U+001F)' => ["pass\x1Fword"],
            'delete character (U+007F)' => ["pass\x7Fword"],

            // C.2.2 — Non-ASCII control characters (C1 range)
            'first C1 control (U+0080)' => ["pass\u{0080}word"],
            'last C1 control (U+009F)' => ["pass\u{009F}word"],
            'syriac abbreviation mark (U+070F)' => ["\u{0710}\u{070F}\u{0710}"],
            'mongolian vowel separator (U+180E)' => ["pass\u{180E}word"],
            'line separator (U+2028)' => ["pass\u{2028}word"],
            'paragraph separator (U+2029)' => ["pass\u{2029}word"],
            'invisible separator (U+2063)' => ["pass\u{2063}word"],
            'musical symbol begin beam (U+1D173)' => ["pass\u{1D173}word"],

            // C.3 — Private use characters
            'first BMP private use (U+E000)' => ["pass\u{E000}word"],
            'last BMP private use (U+F8FF)' => ["pass\u{F8FF}word"],
            'first plane 15 private use (U+F0000)' => ["pass\u{F0000}word"],
            'last plane 16 private use (U+10FFFD)' => ["pass\u{10FFFD}word"],

            // C.4 — Non-character code points
            'first non-character in FDD0-FDEF block (U+FDD0)' => ["pass\u{FDD0}word"],
            'non-character U+FFFE' => ["pass\u{FFFE}word"],
            'non-character U+FFFF' => ["pass\u{FFFF}word"],
            'non-character U+1FFFE' => ["pass\u{1FFFE}word"],
            'non-character U+10FFFF' => ["pass\u{10FFFF}word"],

            // C.6 — Inappropriate for plain text
            'interlinear annotation anchor (U+FFF9)' => ["pass\u{FFF9}word"],
            'replacement character (U+FFFD)' => ["pass\u{FFFD}word"],

            // C.7 — Inappropriate for canonical representation
            'ideographic description character left-to-right (U+2FF0)' => ["pass\u{2FF0}word"],

            // C.8 — Change display properties or deprecated
            'left-to-right mark (U+200E)' => ["pass\u{200E}word"],
            'right-to-left mark (U+200F)' => ["pass\u{200F}word"],
            'left-to-right override (U+202D)' => ["pass\u{202D}word"],

            // C.9 — Tagging characters
            'tag space (U+E0020)' => ["pass\u{E0020}word"],

            // RFC 3454 section 6 — bidirectional strings
            'right-to-left character not at the end (RFC 4013 example)' => ["\u{0627}1"],
            'right-to-left character not at the start' => ["1\u{0627}"],
            'left-to-right between right-to-left characters' => ["\u{0627}a\u{0628}"],
            'trailing newline after a right-to-left character' => ["\u{0627}\n"],

            'invalid UTF-8' => ["pass\xC3\x28word"],
            'invalid UTF-8 split by a character that is mapped to nothing' => ["pass\xC3\u{200B}\xA4word"],
        ];
    }
}
