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

namespace Tests\Unit\FreeDSx\Sasl\Mechanism;

use FreeDSx\Sasl\Exception\SaslException;
use FreeDSx\Sasl\Mechanism\HashAlgorithm;
use FreeDSx\Sasl\Mechanism\ScramCredential;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class ScramCredentialTest extends TestCase
{
    private const SALT_B64 = 'W22ZaJ0SNY7soEsUEjb6gQ==';

    private const KEY = '0123456789abcdef0123456789abcdef';

    public function testStoredFormRoundTrips(): void
    {
        $credential = $this->rfcCredential();
        $value = $credential->toString();

        self::assertStringStartsWith(
            'SCRAM-SHA-256$4096:' . self::SALT_B64 . '$',
            $value,
        );
        self::assertEquals(
            $credential,
            ScramCredential::fromString($value),
        );
    }

    public function testStoredFormAcceptsSpacesAroundTheSeparators(): void
    {
        $credential = $this->rfcCredential();
        $spaced = ' ' . str_replace(
            '$',
            ' $ ',
            $credential->toString(),
        ) . ' ';

        self::assertEquals(
            $credential,
            ScramCredential::fromString($spaced),
        );
    }

    public function testDeriveMatchesTheRfc5803Example(): void
    {
        $credential = ScramCredential::derive(
            HashAlgorithm::SHA1,
            'pencil',
            (string) base64_decode('QSXCR+Q6sek8bf92'),
            4096,
        );

        self::assertSame(
            'SCRAM-SHA-1$4096:QSXCR+Q6sek8bf92$6dlGYMOdZcOPutkcNY8U2g7vK9Y=:D+CSWLOshSulAsxiupA+qs2/fTE=',
            $credential->toString(),
        );
    }

    public function testItMatchesTheRightPassword(): void
    {
        self::assertTrue($this->rfcCredential()->isPassword('pencil'));
    }

    public function testItDoesNotMatchAWrongPassword(): void
    {
        self::assertFalse($this->rfcCredential()->isPassword('pencils'));
    }

    public function testItDoesNotMatchAPasswordSaslPrepRefuses(): void
    {
        self::assertFalse($this->rfcCredential()->isPassword("pen\x00cil"));
    }

    #[DataProvider('malformedValues')]
    public function testStoredFormRefusesAMalformedValue(string $value): void
    {
        $this->expectException(SaslException::class);

        ScramCredential::fromString($value);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function malformedValues(): array
    {
        $keys = base64_encode(self::KEY) . ':' . base64_encode(self::KEY);

        return [
            'missing the keys' => [
                'SCRAM-SHA-256$4096:' . self::SALT_B64,
            ],
            'unknown scheme' => [
                'SCRAM-MD5$4096:' . self::SALT_B64 . '$' . $keys,
            ],
            'channel binding scheme' => [
                'SCRAM-SHA-256-PLUS$4096:' . self::SALT_B64 . '$' . $keys,
            ],
            'lowercase scheme' => [
                'scram-sha-256$4096:' . self::SALT_B64 . '$' . $keys,
            ],
            'zero iterations' => [
                'SCRAM-SHA-256$0:' . self::SALT_B64 . '$' . $keys,
            ],
            'keys of another hash' => [
                'SCRAM-SHA-1$4096:' . self::SALT_B64 . '$' . $keys,
            ],
            'invalid base64' => [
                'SCRAM-SHA-256$4096:a=b$' . $keys,
            ],
            'trailing newline' => [
                'SCRAM-SHA-256$4096:' . self::SALT_B64 . '$' . $keys . "\n",
            ],
        ];
    }

    public function testItRefusesAnEmptySalt(): void
    {
        $this->expectException(SaslException::class);

        new ScramCredential(
            HashAlgorithm::SHA256,
            '',
            4096,
            self::KEY,
            self::KEY,
        );
    }

    public function testItRefusesAnIterationCountAboveTheMaximum(): void
    {
        $this->expectException(SaslException::class);

        ScramCredential::derive(
            HashAlgorithm::SHA256,
            'pencil',
            'salt',
            ScramCredential::MAX_ITERATIONS + 1,
        );
    }

    public function testDeriveRefusesAPasswordSaslPrepProhibits(): void
    {
        $this->expectException(SaslException::class);

        ScramCredential::derive(
            HashAlgorithm::SHA256,
            "pen\x00cil",
            'salt',
            4096,
        );
    }

    public function testDeriveAppliesSaslPrepToThePassword(): void
    {
        self::assertEquals(
            ScramCredential::derive(
                HashAlgorithm::SHA256,
                'IX',
                'salt',
                4096,
            ),
            ScramCredential::derive(
                HashAlgorithm::SHA256,
                "\u{2168}",
                'salt',
                4096,
            ),
        );
    }

    public function testAProofOfTheWrongLengthIsNotValid(): void
    {
        self::assertFalse($this->rfcCredential()->isValidProof(
            'short',
            'auth-message',
        ));
    }

    private function rfcCredential(): ScramCredential
    {
        return ScramCredential::derive(
            HashAlgorithm::SHA256,
            'pencil',
            (string) base64_decode(self::SALT_B64),
            4096,
        );
    }
}
