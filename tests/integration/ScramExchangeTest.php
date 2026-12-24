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

namespace Tests\Integration\FreeDSx\Sasl;

use FreeDSx\Sasl\Exception\SaslException;
use FreeDSx\Sasl\Mechanism\HashAlgorithm;
use FreeDSx\Sasl\Mechanism\MechanismName;
use FreeDSx\Sasl\Mechanism\ScramCredential;
use FreeDSx\Sasl\Options\ScramOptions;
use FreeDSx\Sasl\Options\SelectOptions;
use FreeDSx\Sasl\Sasl;
use FreeDSx\Sasl\SaslContext;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class ScramExchangeTest extends TestCase
{
    private const CBIND_TYPE = 'tls-exporter';

    private const CBIND_DATA = 'channel data';

    private Sasl $sasl;

    protected function setUp(): void
    {
        $this->sasl = new Sasl();
    }

    #[DataProvider('scramMechanisms')]
    public function testBothSidesAuthenticateEachOther(MechanismName $mechanism): void
    {
        $options = $mechanism->isChannelBinding()
            ? $this->bindingOptions()
            : new ScramOptions();

        [$client, $server] = $this->exchange(
            $mechanism,
            (clone $options)->setUsername('user')->setPassword('pencil'),
            (clone $options)->setPassword('pencil'),
        );

        self::assertTrue($client->isAuthenticated());
        self::assertTrue($server->isAuthenticated());
    }

    public function testAUsernameWithReservedCharactersAuthenticates(): void
    {
        [$client, $server] = $this->exchange(
            MechanismName::SCRAM_SHA256,
            (new ScramOptions())->setUsername('cn=user,dc=example')->setPassword('pencil'),
            (new ScramOptions())->setPassword('pencil'),
        );

        self::assertTrue($client->isAuthenticated());
        self::assertTrue($server->isAuthenticated());
    }

    public function testADecomposedPasswordMatchesACredentialStoredFromItsComposedForm(): void
    {
        $credential = ScramCredential::derive(
            HashAlgorithm::SHA256,
            "p\u{00E4}ss",
            'a salt',
            4096,
        );

        [, $server] = $this->exchange(
            MechanismName::SCRAM_SHA256,
            (new ScramOptions())->setUsername('user')->setPassword("pa\u{0308}ss"),
            (new ScramOptions())->setCredential(ScramCredential::fromString($credential->toString())),
        );

        self::assertTrue($server->isAuthenticated());
    }

    public function testAClientThatCanBindSelectsAndCompletesABindingMechanism(): void
    {
        $mechanism = $this->sasl->select(
            [
                MechanismName::SCRAM_SHA512,
                MechanismName::SCRAM_SHA256,
                MechanismName::SCRAM_SHA256_PLUS,
            ],
            (new SelectOptions())->setUseChannelBinding(true),
        );

        [$client, $server] = $this->exchange(
            $mechanism->getName(),
            $this->bindingOptions()->setUsername('user')->setPassword('pencil'),
            $this->bindingOptions()->setPassword('pencil'),
        );

        self::assertSame(
            MechanismName::SCRAM_SHA256_PLUS,
            $mechanism->getName(),
        );
        self::assertTrue($client->isAuthenticated());
        self::assertTrue($server->isAuthenticated());
    }

    public function testRemovingTheBindingMechanismsFromTheServersListIsDetected(): void
    {
        $mechanism = $this->sasl->select(
            [MechanismName::SCRAM_SHA256],
            (new SelectOptions())->setUseChannelBinding(true),
        );

        $this->expectException(SaslException::class);
        $this->expectExceptionMessage('server-does-support-channel-binding');

        $this->exchange(
            $mechanism->getName(),
            $this->bindingOptions()->setUsername('user')->setPassword('pencil'),
            $this->bindingOptions()->setPassword('pencil'),
        );
    }

    public function testAServerWithEmptyBindingDataRefusesABindingClient(): void
    {
        $this->expectException(SaslException::class);
        $this->expectExceptionMessage('channel-binding-not-supported');

        $this->exchange(
            MechanismName::SCRAM_SHA256_PLUS,
            $this->bindingOptions()->setUsername('user')->setPassword('pencil'),
            $this->bindingOptions()->setCbindData('')->setPassword('pencil'),
        );
    }

    public function testAClientCannotReplaceItsAuthzidWithAnotherAttribute(): void
    {
        $server = $this->sasl->get(MechanismName::SCRAM_SHA256)->challenge(serverMode: true);

        $this->expectException(SaslException::class);
        $this->expectExceptionMessage('must be a single letter');

        $server->challenge(
            'n,a=user,n=user,r=clientnonce,authzid=admin',
            (new ScramOptions())->setPassword('pencil'),
        );
    }

    /**
     * @return iterable<string, array{MechanismName}>
     */
    public static function scramMechanisms(): iterable
    {
        foreach (MechanismName::cases() as $mechanism) {
            if ($mechanism->isScram()) {
                yield $mechanism->value => [$mechanism];
            }
        }
    }

    /**
     * @return array{SaslContext, SaslContext} the client and the server context
     */
    private function exchange(
        MechanismName $mechanism,
        ScramOptions $clientOptions,
        ScramOptions $serverOptions,
    ): array {
        $client = $this->sasl->get($mechanism)->challenge();
        $server = $this->sasl->get($mechanism)->challenge(serverMode: true);

        $clientFirst = $client->challenge(
            null,
            $clientOptions,
        )->getResponse();
        $serverFirst = $server->challenge(
            $clientFirst,
            $serverOptions,
        )->getResponse();
        $clientFinal = $client->challenge(
            $serverFirst,
            $clientOptions,
        )->getResponse();
        $serverContext = $server->challenge(
            $clientFinal,
            $serverOptions,
        );
        $clientContext = $client->challenge(
            $serverContext->getResponse(),
            $clientOptions,
        );

        return [
            $clientContext,
            $serverContext,
        ];
    }

    private function bindingOptions(): ScramOptions
    {
        return (new ScramOptions())
            ->setCbindType(self::CBIND_TYPE)
            ->setCbindData(self::CBIND_DATA);
    }
}
