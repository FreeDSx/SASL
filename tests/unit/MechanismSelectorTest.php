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
use FreeDSx\Sasl\Mechanism\AnonymousMechanism;
use FreeDSx\Sasl\Mechanism\CramMD5Mechanism;
use FreeDSx\Sasl\Mechanism\DigestMD5Mechanism;
use FreeDSx\Sasl\Mechanism\MechanismInterface;
use FreeDSx\Sasl\Mechanism\MechanismName;
use FreeDSx\Sasl\Mechanism\PlainMechanism;
use FreeDSx\Sasl\Mechanism\ScramMechanism;
use FreeDSx\Sasl\MechanismSelector;
use FreeDSx\Sasl\Options\SelectOptions;
use FreeDSx\Sasl\Sasl;
use FreeDSx\Sasl\SecurityStrength;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class MechanismSelectorTest extends TestCase
{
    private MechanismSelector $selector;

    protected function setUp(): void
    {
        $this->selector = new MechanismSelector([
            new PlainMechanism(),
            new CramMD5Mechanism(),
            new AnonymousMechanism(),
            new DigestMD5Mechanism(),
        ]);
    }

    public function testSelectWithNoChoicesSpecified(): void
    {
        $choice = $this->selector->select();

        self::assertSame(MechanismName::DIGEST_MD5, $choice->getName());
    }

    public function testSelectWithAnonymousOrAuthOnly(): void
    {
        $choice = $this->selector->select([MechanismName::CRAM_MD5, MechanismName::ANONYMOUS]);

        self::assertSame(MechanismName::CRAM_MD5, $choice->getName());
    }

    #[DataProvider('securityLayerCases')]
    public function testSelectOnlyConsidersAMechanismWithTheSecurityLayerAskedFor(
        bool $supportsIntegrity,
        bool $supportsPrivacy,
        SelectOptions $options,
    ): void {
        $layered = $this->createMock(MechanismInterface::class);
        $layered->method('getName')
            ->willReturn(MechanismName::DIGEST_MD5);
        $layered->method('securityStrength')
            ->willReturn(new SecurityStrength(
                supportsIntegrity: $supportsIntegrity,
                supportsPrivacy: $supportsPrivacy,
                supportsAuth: true,
                isPlainTextAuth: false,
                maxKeySize: 128,
            ));
        $selector = new MechanismSelector([
            new ScramMechanism(MechanismName::SCRAM_SHA256),
            $layered,
        ]);

        self::assertSame(
            $layered,
            $selector->select(
                [],
                $options,
            ),
        );
    }

    /**
     * @return array<string, array{bool, bool, SelectOptions}>
     */
    public static function securityLayerCases(): array
    {
        return [
            'integrity' => [true, false, (new SelectOptions())->setUseIntegrity(true)],
            'privacy' => [false, true, (new SelectOptions())->setUsePrivacy(true)],
        ];
    }

    public function testSelectWithoutPrivacyOrIntegrityStillSelectsTheBetterChoiceForAuth(): void
    {
        $choice = $this->selector->select([], null);

        self::assertSame(MechanismName::DIGEST_MD5, $choice->getName());
    }

    public function testSelectChoosesAuthChoicesCorrectly(): void
    {
        $choice = $this->selector->select([MechanismName::ANONYMOUS, MechanismName::PLAIN, MechanismName::CRAM_MD5]);

        self::assertSame(MechanismName::CRAM_MD5, $choice->getName());
    }

    public function testSelectChoosesAuthOverAnon(): void
    {
        $choice = $this->selector->select([MechanismName::ANONYMOUS, MechanismName::PLAIN]);

        self::assertSame(MechanismName::PLAIN, $choice->getName());
    }

    public function testSelectThrowsAnExceptionIfNoMechsMeetsIntegrityRequirements(): void
    {
        $this->expectException(SaslException::class);

        $this->selector->select(
            [MechanismName::ANONYMOUS, MechanismName::PLAIN, MechanismName::CRAM_MD5],
            (new SelectOptions())->setUseIntegrity(true),
        );
    }

    public function testSelectThrowsAnExceptionIfNoMechsMeetsPrivacyRequirements(): void
    {
        $this->expectException(SaslException::class);

        $this->selector->select(
            [MechanismName::ANONYMOUS, MechanismName::PLAIN, MechanismName::CRAM_MD5],
            (new SelectOptions())->setUsePrivacy(true),
        );
    }

    public function testSelectThrowsAnExceptionIfNoSupportedMechsAreFound(): void
    {
        $this->expectException(SaslException::class);

        $this->selector->select([MechanismName::SCRAM_SHA1]);
    }

    /**
     * @param MechanismName[] $offered
     */
    #[DataProvider('preferenceCases')]
    public function testSelectPrefersTheStrongestUsableMechanism(
        array $offered,
        SelectOptions $options,
        MechanismName $expected,
    ): void {
        self::assertSame(
            $expected,
            (new Sasl())->select(
                $offered,
                $options,
            )->getName(),
        );
    }

    /**
     * @param MechanismName[] $offered
     */
    #[DataProvider('unusableCases')]
    public function testSelectLeavesOutAMechanismThatNeedsMoreThanAPassword(array $offered): void
    {
        $this->expectException(SaslException::class);

        (new Sasl())->select($offered);
    }

    /**
     * @param MechanismName[] $offered
     */
    #[DataProvider('weakFallbackCases')]
    public function testSelectRefusesAnUnprotectedMechanismWhenScramIsOnlyOfferedWithChannelBinding(array $offered): void
    {
        $this->expectException(SaslException::class);
        $this->expectExceptionMessage('channel binding enabled');

        (new Sasl())->select($offered);
    }

    /**
     * @return array<string, array{MechanismName[]}>
     */
    public static function weakFallbackCases(): array
    {
        return [
            'PLAIN' => [[MechanismName::PLAIN, MechanismName::SCRAM_SHA256_PLUS]],
            'ANONYMOUS' => [[MechanismName::SCRAM_SHA256_PLUS, MechanismName::ANONYMOUS]],
        ];
    }

    /**
     * @return array<string, array{MechanismName[], SelectOptions, MechanismName}>
     */
    public static function preferenceCases(): array
    {
        return [
            'SCRAM over DIGEST-MD5' => [
                [MechanismName::DIGEST_MD5, MechanismName::SCRAM_SHA256],
                new SelectOptions(),
                MechanismName::SCRAM_SHA256,
            ],
            'SCRAM over CRAM-MD5 and EXTERNAL' => [
                [MechanismName::CRAM_MD5, MechanismName::EXTERNAL, MechanismName::SCRAM_SHA1],
                new SelectOptions(),
                MechanismName::SCRAM_SHA1,
            ],
            'the stronger SCRAM hash' => [
                [MechanismName::SCRAM_SHA1, MechanismName::SCRAM_SHA256, MechanismName::SCRAM_SHA512],
                new SelectOptions(),
                MechanismName::SCRAM_SHA512,
            ],
            'no channel binding without binding data' => [
                [MechanismName::SCRAM_SHA512_PLUS, MechanismName::SCRAM_SHA256],
                new SelectOptions(),
                MechanismName::SCRAM_SHA256,
            ],
            'channel binding over a stronger hash with binding data' => [
                [MechanismName::SCRAM_SHA512, MechanismName::SCRAM_SHA1_PLUS],
                (new SelectOptions())->setUseChannelBinding(true),
                MechanismName::SCRAM_SHA1_PLUS,
            ],
            'channel binding over PLAIN with binding data' => [
                [MechanismName::PLAIN, MechanismName::SCRAM_SHA256_PLUS],
                (new SelectOptions())->setUseChannelBinding(true),
                MechanismName::SCRAM_SHA256_PLUS,
            ],
            'CRAM-MD5 when SCRAM needs channel binding' => [
                [MechanismName::CRAM_MD5, MechanismName::PLAIN, MechanismName::SCRAM_SHA256_PLUS],
                new SelectOptions(),
                MechanismName::CRAM_MD5,
            ],
            'PLAIN when EXTERNAL was not asked for' => [
                [MechanismName::EXTERNAL, MechanismName::PLAIN],
                new SelectOptions(),
                MechanismName::PLAIN,
            ],
            'EXTERNAL when asked for' => [
                [MechanismName::SCRAM_SHA512, MechanismName::EXTERNAL],
                (new SelectOptions())->setUseExternal(true),
                MechanismName::EXTERNAL,
            ],
        ];
    }

    /**
     * @return array<string, array{MechanismName[]}>
     */
    public static function unusableCases(): array
    {
        return [
            'only channel binding' => [[MechanismName::SCRAM_SHA256_PLUS]],
            'only EXTERNAL' => [[MechanismName::EXTERNAL]],
        ];
    }
}
