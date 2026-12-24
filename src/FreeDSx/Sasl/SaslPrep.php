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

namespace FreeDSx\Sasl;

use FreeDSx\Sasl\Exception\SaslException;
use Normalizer;
use SensitiveParameter;

use function is_string;

/**
 * Implements the SASLprep string preparation profile (RFC 4013) over the stringprep framework (RFC 3454).
 *
 * Unassigned code points (table A.1) are allowed, as the RFC has it for query strings but not for stored strings.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final class SaslPrep
{
    /**
     * Maps named capture group names (from PROHIBITED_PATTERN) to their exception messages.
     * C.2.1 and C.2.2 share the 'control' group since they produce the same error.
     */
    private const PROHIBITED_ERRORS = [
        'control' => self::ERR_CONTROL_CHAR,
        'private' => self::ERR_PRIVATE_USE,
        'nonchar' => self::ERR_NON_CHARACTER,
        'plaintext' => self::ERR_PLAIN_TEXT,
        'canonical' => self::ERR_CANONICAL,
        'display' => self::ERR_DISPLAY_PROP,
        'tagging' => self::ERR_TAGGING,
    ];

    /**
     * Single-pass pattern covering all RFC 4013 §2.3 prohibited ranges via named groups.
     * C.2.1 (ASCII control) and C.2.2 (non-ASCII control) share the 'control' group.
     * C.5 (surrogates) is handled by the UTF-8 check, since valid UTF-8 cannot encode them.
     */
    private const PROHIBITED_PATTERN =
        '/(?P<control>[\x00-\x1F\x7F\x{0080}-\x{009F}\x{06DD}\x{070F}\x{180E}\x{2028}\x{2029}' // C.2.1 + C.2.2
        . '\x{2061}-\x{2063}\x{1D173}-\x{1D17A}])'
        . '|(?P<private>[\x{E000}-\x{F8FF}\x{F0000}-\x{FFFFD}\x{100000}-\x{10FFFD}])' // C.3
        . '|(?P<nonchar>[\x{FDD0}-\x{FDEF}\x{FFFE}\x{FFFF}\x{1FFFE}\x{1FFFF}\x{2FFFE}\x{2FFFF}' // C.4
        . '\x{3FFFE}\x{3FFFF}\x{4FFFE}\x{4FFFF}\x{5FFFE}\x{5FFFF}\x{6FFFE}\x{6FFFF}\x{7FFFE}\x{7FFFF}'
        . '\x{8FFFE}\x{8FFFF}\x{9FFFE}\x{9FFFF}\x{AFFFE}\x{AFFFF}\x{BFFFE}\x{BFFFF}\x{CFFFE}\x{CFFFF}'
        . '\x{DFFFE}\x{DFFFF}\x{EFFFE}\x{EFFFF}\x{FFFFE}\x{FFFFF}\x{10FFFE}\x{10FFFF}])'
        . '|(?P<plaintext>[\x{FFF9}-\x{FFFD}])'               // C.6
        . '|(?P<canonical>[\x{2FF0}-\x{2FFB}])'               // C.7
        . '|(?P<display>[\x{0340}\x{0341}\x{200E}\x{200F}\x{202A}-\x{202E}\x{206A}-\x{206F}])' // C.8
        . '|(?P<tagging>[\x{E0001}\x{E0020}-\x{E007F}])/u';   // C.9

    private const RIGHT_TO_LEFT = '\p{bc:R}\p{bc:AL}';

    /**
     * Matches a string with no right-to-left characters, or with them at both ends and no left-to-right ones.
     */
    private const BIDIRECTIONAL_PATTERN = '/\A(?:[^' . self::RIGHT_TO_LEFT . ']*+'
        . '|(?!.*\p{bc:L})[' . self::RIGHT_TO_LEFT . '](?:.*[' . self::RIGHT_TO_LEFT . '])?)\z/su';

    /**
     * Characters from RFC 3454 Table B.1 that are commonly mapped to nothing.
     * Applied as the first step, before space mapping and normalization.
     */
    private const MAP_TO_NOTHING = [
        "\u{00AD}", // SOFT HYPHEN
        "\u{034F}", // COMBINING GRAPHEME JOINER
        "\u{1806}", // MONGOLIAN TODO SOFT HYPHEN
        "\u{180B}", // MONGOLIAN FREE VARIATION SELECTOR ONE
        "\u{180C}", // MONGOLIAN FREE VARIATION SELECTOR TWO
        "\u{180D}", // MONGOLIAN FREE VARIATION SELECTOR THREE
        "\u{200B}", // ZERO WIDTH SPACE
        "\u{200C}", // ZERO WIDTH NON-JOINER
        "\u{200D}", // ZERO WIDTH JOINER
        "\u{2060}", // WORD JOINER
        "\u{FE00}", // VARIATION SELECTOR-1
        "\u{FE01}", // VARIATION SELECTOR-2
        "\u{FE02}", // VARIATION SELECTOR-3
        "\u{FE03}", // VARIATION SELECTOR-4
        "\u{FE04}", // VARIATION SELECTOR-5
        "\u{FE05}", // VARIATION SELECTOR-6
        "\u{FE06}", // VARIATION SELECTOR-7
        "\u{FE07}", // VARIATION SELECTOR-8
        "\u{FE08}", // VARIATION SELECTOR-9
        "\u{FE09}", // VARIATION SELECTOR-10
        "\u{FE0A}", // VARIATION SELECTOR-11
        "\u{FE0B}", // VARIATION SELECTOR-12
        "\u{FE0C}", // VARIATION SELECTOR-13
        "\u{FE0D}", // VARIATION SELECTOR-14
        "\u{FE0E}", // VARIATION SELECTOR-15
        "\u{FE0F}", // VARIATION SELECTOR-16
        "\u{FEFF}", // ZERO WIDTH NO-BREAK SPACE (BOM)
    ];

    /**
     * Non-ASCII space characters from RFC 3454 Table C.1.2.
     * Each is mapped to a single ASCII space (U+0020).
     * Note: U+200B is intentionally absent — it is already deleted by MAP_TO_NOTHING (Table B.1).
     */
    private const MAP_TO_SPACE = [
        "\u{00A0}", // NO-BREAK SPACE
        "\u{1680}", // OGHAM SPACE MARK
        "\u{2000}", // EN QUAD
        "\u{2001}", // EM QUAD
        "\u{2002}", // EN SPACE
        "\u{2003}", // EM SPACE
        "\u{2004}", // THREE-PER-EM SPACE
        "\u{2005}", // FOUR-PER-EM SPACE
        "\u{2006}", // SIX-PER-EM SPACE
        "\u{2007}", // FIGURE SPACE
        "\u{2008}", // PUNCTUATION SPACE
        "\u{2009}", // THIN SPACE
        "\u{200A}", // HAIR SPACE
        "\u{202F}", // NARROW NO-BREAK SPACE
        "\u{205F}", // MEDIUM MATHEMATICAL SPACE
        "\u{3000}", // IDEOGRAPHIC SPACE
    ];

    private const ERR_CONTROL_CHAR = 'String contains a prohibited control character.';

    private const ERR_PRIVATE_USE = 'String contains a prohibited private use character.';

    private const ERR_NON_CHARACTER = 'String contains a prohibited non-character code point.';

    private const ERR_PLAIN_TEXT = 'String contains a character inappropriate for plain text.';

    private const ERR_CANONICAL = 'String contains a character inappropriate for canonical representation.';

    private const ERR_DISPLAY_PROP = 'String contains a deprecated or display-property-altering character.';

    private const ERR_TAGGING = 'String contains a prohibited tagging character.';

    private const ERR_BIDIRECTIONAL = 'String mixes right-to-left characters with others in a prohibited way.';

    private const ERR_BIDIRECTIONAL_UNCHECKED = 'String could not be checked for right-to-left characters. '
        . 'Non-ASCII strings require PCRE2 10.40 or newer, and PHP is using %s.';

    /**
     * Prepares a string according to the SASLprep profile (RFC 4013).
     *
     * @throws SaslException if the string is not valid UTF-8, contains a prohibited character, or fails the bidi check.
     */
    public static function prepare(#[SensitiveParameter] string $input): string
    {
        // Checked before anything is removed, as removing bytes could turn invalid UTF-8 into valid UTF-8.
        if (preg_match('//u', $input) !== 1) {
            throw new SaslException('The string is not valid UTF-8.');
        }

        // Step 1: Map characters commonly mapped to nothing (RFC 3454 Table B.1).
        $input = str_replace(
            self::MAP_TO_NOTHING,
            '',
            $input
        );

        // Step 2: Map non-ASCII space characters to ASCII space (RFC 3454 Table C.1.2).
        $input = str_replace(
            self::MAP_TO_SPACE,
            ' ',
            $input
        );

        // Step 3: Unicode NFKC normalization (RFC 3454 §7).
        $input = self::normalize($input);

        // Step 4: Check for prohibited output characters (RFC 4013 §2.3).
        self::checkProhibited($input);

        // Step 5: Check the bidirectional rules (RFC 3454 §6).
        self::checkBidirectional($input);

        return $input;
    }

    /**
     * Checks that right-to-left text starts and ends the string, with no left-to-right text in it (RFC 3454 §6).
     *
     * @throws SaslException
     */
    private static function checkBidirectional(#[SensitiveParameter] string $input): void
    {
        // ASCII always passes, and skipping it avoids needing PCRE2 10.40 for the properties in the pattern.
        if (preg_match('/[^\x00-\x7F]/', $input) !== 1) {
            return;
        }

        // The warning an older PCRE2 raises for the pattern is silenced, as the exception explains it instead.
        $result = @preg_match(
            self::BIDIRECTIONAL_PATTERN,
            $input,
        );

        if ($result === false) {
            throw new SaslException(sprintf(
                self::ERR_BIDIRECTIONAL_UNCHECKED,
                PCRE_VERSION,
            ));
        }
        if ($result !== 1) {
            throw new SaslException(self::ERR_BIDIRECTIONAL);
        }
    }

    /**
     * Checks the string for prohibited output characters per RFC 4013 §2.3.
     *
     * @throws SaslException
     */
    private static function checkProhibited(#[SensitiveParameter] string $input): void
    {
        if (preg_match(self::PROHIBITED_PATTERN, $input, $matches) !== 1) {
            return;
        }

        foreach (self::PROHIBITED_ERRORS as $group => $message) {
            if (isset($matches[$group]) && $matches[$group] !== '') {
                throw new SaslException($message);
            }
        }
    }

    /**
     * @throws SaslException
     */
    private static function normalize(#[SensitiveParameter] string $input): string
    {
        $normalized = Normalizer::normalize(
            $input,
            Normalizer::FORM_KC,
        );

        if (!is_string($normalized)) {
            throw new SaslException('The string could not be normalized.');
        }

        return $normalized;
    }
}
