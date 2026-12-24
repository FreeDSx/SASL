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

namespace Tests\Unit\FreeDSx\Sasl\Challenge;

use FreeDSx\Sasl\Challenge\ScramChallenge;
use FreeDSx\Sasl\Exception\SaslException;
use FreeDSx\Sasl\Mechanism\HashAlgorithm;
use FreeDSx\Sasl\Mechanism\ScramCredential;
use FreeDSx\Sasl\Options\ScramOptions;
use FreeDSx\Sasl\SaslContext;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Test vectors from RFC 5802 Appendix B (SCRAM-SHA-1):
 *
 *   username:  user
 *   password:  pencil
 *   cnonce:    fyko+d2lbbFgONRv9qkxdawL
 *   snonce:    3rfcNHYJY1ZVvWVs7j
 *   salt:      QSXCR+Q6sek8bf92  (base64)
 *   iterations: 4096
 */
final class ScramChallengeTest extends TestCase
{
    private const USERNAME = 'user';

    private const PASSWORD = 'pencil';

    private const CNONCE = 'fyko+d2lbbFgONRv9qkxdawL';

    private const SNONCE = '3rfcNHYJY1ZVvWVs7j';

    private const SALT_B64 = 'QSXCR+Q6sek8bf92';

    private const ITERATIONS = 4096;

    private const CLIENT_FIRST = 'n,,n=user,r=fyko+d2lbbFgONRv9qkxdawL';

    private const SERVER_FIRST = 'r=fyko+d2lbbFgONRv9qkxdawL3rfcNHYJY1ZVvWVs7j,s=QSXCR+Q6sek8bf92,i=4096';

    private const CLIENT_FINAL = 'c=biws,r=fyko+d2lbbFgONRv9qkxdawL3rfcNHYJY1ZVvWVs7j,p=v0X8v3Bz2T0CJGbJQyF0X+HI4Ts=';

    private const SERVER_FINAL = 'v=rmF9pqV8S7suAoZWja4dJRkFsKQ=';

    private const SHA256_SNONCE = '%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0';

    private const SHA256_SALT_B64 = 'W22ZaJ0SNY7soEsUEjb6gQ==';

    private const SHA256_CLIENT_FIRST = 'n,,n=user,r=rOprNGfwEbeRWgbNEkqO';

    private const SHA256_SERVER_FIRST = 'r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,'
        . 's=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096';

    private const SHA256_CLIENT_FINAL = 'c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,'
        . 'p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=';

    private const SHA256_SERVER_FINAL = 'v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=';

    private ScramChallenge $challenge;

    protected function setUp(): void
    {
        $this->challenge = new ScramChallenge(false, HashAlgorithm::SHA1);
    }

    public function testClientFirstMessageMatchesRfcVector(): void
    {
        $context = $this->challenge->challenge(
            null,
            (new ScramOptions())->setUsername(self::USERNAME)->setCnonce(self::CNONCE),
        );

        self::assertSame(self::CLIENT_FIRST, $context->getResponse());
        self::assertFalse($context->isComplete());
    }

    public function testClientFinalMessageMatchesRfcVector(): void
    {
        $this->challenge->challenge(
            null,
            (new ScramOptions())->setUsername(self::USERNAME)->setCnonce(self::CNONCE),
        );

        $context = $this->challenge->challenge(
            self::SERVER_FIRST,
            (new ScramOptions())->setPassword(self::PASSWORD),
        );

        self::assertSame(self::CLIENT_FINAL, $context->getResponse());
        self::assertFalse($context->isComplete());
    }

    public function testClientCompletesAndAuthenticatesOnValidServerFinal(): void
    {
        $this->challenge->challenge(
            null,
            (new ScramOptions())->setUsername(self::USERNAME)->setCnonce(self::CNONCE),
        );
        $this->challenge->challenge(
            self::SERVER_FIRST,
            (new ScramOptions())->setPassword(self::PASSWORD),
        );
        $context = $this->challenge->challenge(self::SERVER_FINAL);

        self::assertNull($context->getResponse());
        self::assertTrue($context->isComplete());
        self::assertTrue($context->isAuthenticated());
    }

    public function testClientThrowsExceptionOnServerFinalWithError(): void
    {
        $this->expectException(SaslException::class);

        $this->challenge->challenge(
            null,
            (new ScramOptions())->setUsername(self::USERNAME)->setCnonce(self::CNONCE),
        );
        $this->challenge->challenge(
            self::SERVER_FIRST,
            (new ScramOptions())->setPassword(self::PASSWORD),
        );
        $this->challenge->challenge('e=unknown-user');
    }

    public function testClientThrowsExceptionOnInvalidServerSignature(): void
    {
        $this->expectException(SaslException::class);

        $this->challenge->challenge(
            null,
            (new ScramOptions())->setUsername(self::USERNAME)->setCnonce(self::CNONCE),
        );
        $this->challenge->challenge(
            self::SERVER_FIRST,
            (new ScramOptions())->setPassword(self::PASSWORD),
        );
        $this->challenge->challenge('v=aW52YWxpZHNpZ25hdHVyZQ==');
    }

    #[DataProvider('serverFinalsWithoutAProof')]
    public function testClientRefusesAServerFinalMessageBeforeItSentItsProof(string $serverFinal): void
    {
        $this->challenge->challenge(
            null,
            (new ScramOptions())->setUsername(self::USERNAME)->setCnonce(self::CNONCE),
        );

        $this->expectException(SaslException::class);

        $this->challenge->challenge($serverFinal);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function serverFinalsWithoutAProof(): array
    {
        return [
            'empty signature' => ['v='],
            'some signature' => [self::SERVER_FINAL],
        ];
    }

    public function testClientRefusesASecondServerFirstMessage(): void
    {
        $this->clientAtClientFinal();

        $this->expectException(SaslException::class);

        $this->challenge->challenge(
            self::SERVER_FIRST,
            (new ScramOptions())->setPassword(self::PASSWORD),
        );
    }

    public function testClientRefusesAMessageAfterTheExchangeCompleted(): void
    {
        $this->clientAtClientFinal();
        $this->challenge->challenge(self::SERVER_FINAL);

        $this->expectException(SaslException::class);

        $this->challenge->challenge(self::SERVER_FINAL);
    }

    public function testClientReportsAnErrorTheServerSendsInPlaceOfItsFirstMessage(): void
    {
        $this->challenge->challenge(
            null,
            (new ScramOptions())->setUsername(self::USERNAME)->setCnonce(self::CNONCE),
        );

        $this->expectException(SaslException::class);
        $this->expectExceptionMessage('unknown-user');

        $this->challenge->challenge('e=unknown-user');
    }

    public function testClientRefusesAUsernameThatPreparesToNothing(): void
    {
        $this->expectException(SaslException::class);

        $this->challenge->challenge(
            null,
            (new ScramOptions())->setUsername("\u{00AD}"),
        );
    }

    #[DataProvider('bindingCapableOptions')]
    public function testClientThatCouldHaveBoundTheChannelSaysTheServerDoesNotSupportIt(ScramOptions $options): void
    {
        $context = $this->challenge->challenge(
            null,
            $options->setUsername(self::USERNAME),
        );

        self::assertStringStartsWith(
            'y,,',
            (string) $context->getResponse(),
        );
    }

    /**
     * @return array<string, array{ScramOptions}>
     */
    public static function bindingCapableOptions(): array
    {
        return [
            'binding type' => [(new ScramOptions())->setCbindType('tls-exporter')],
            'binding data' => [(new ScramOptions())->setCbindData('data')],
        ];
    }

    public function testBindingClientRequiresABindingType(): void
    {
        $this->expectException(SaslException::class);

        self::bindingClient()->challenge(
            null,
            (new ScramOptions())->setUsername(self::USERNAME)->setCbindData('data'),
        );
    }

    public function testBindingClientRequiresBindingData(): void
    {
        $client = self::bindingClient();
        $client->challenge(
            null,
            (new ScramOptions())
                ->setUsername(self::USERNAME)
                ->setCnonce(self::CNONCE)
                ->setCbindType('tls-exporter'),
        );

        $this->expectException(SaslException::class);
        $this->expectExceptionMessage('Channel binding data is required');

        $client->challenge(
            self::SERVER_FIRST,
            (new ScramOptions())->setPassword(self::PASSWORD),
        );
    }

    public function testClientThrowsExceptionWhenNonceDoesNotBeginWithClientNonce(): void
    {
        $this->expectException(SaslException::class);

        $this->challenge->challenge(
            null,
            (new ScramOptions())->setUsername(self::USERNAME)->setCnonce(self::CNONCE),
        );
        $this->challenge->challenge(
            'r=wrongnonce,s=' . self::SALT_B64 . ',i=' . self::ITERATIONS,
            (new ScramOptions())->setPassword(self::PASSWORD),
        );
    }

    public function testClientThrowsExceptionWhenUsernameIsMissing(): void
    {
        $this->expectException(SaslException::class);

        $this->challenge->challenge();
    }

    public function testClientThrowsExceptionWhenPasswordIsMissing(): void
    {
        $this->expectException(SaslException::class);

        $this->challenge->challenge(
            null,
            (new ScramOptions())->setUsername(self::USERNAME)->setCnonce(self::CNONCE),
        );
        $this->challenge->challenge(self::SERVER_FIRST);
    }

    public function testARefusedPasswordIsNotInTheStackTrace(): void
    {
        ini_set('zend.exception_ignore_args', '0');
        $this->challenge->challenge(
            null,
            (new ScramOptions())->setUsername(self::USERNAME)->setCnonce(self::CNONCE),
        );

        try {
            $this->challenge->challenge(
                self::SERVER_FIRST,
                (new ScramOptions())->setPassword("hunter2\x07"),
            );
            self::fail('The password must be refused.');
        } catch (SaslException $e) {
            self::assertStringNotContainsString(
                'hunter2',
                $e->getTraceAsString(),
            );
        } finally {
            ini_restore('zend.exception_ignore_args');
        }
    }

    public function testClientEncodesSpecialCharactersInUsername(): void
    {
        $context = $this->challenge->challenge(
            null,
            (new ScramOptions())->setUsername('user=name,test')->setCnonce(self::CNONCE),
        );

        self::assertStringContainsString('n=user=3Dname=2Ctest', (string) $context->getResponse());
    }

    public function testChannelBindingClientFirstUsesCorrectGs2Header(): void
    {
        $plusChallenge = new ScramChallenge(false, HashAlgorithm::SHA256, true);
        $context = $plusChallenge->challenge(
            null,
            (new ScramOptions())->setUsername(self::USERNAME)->setCnonce(self::CNONCE)->setCbindType('tls-unique'),
        );

        self::assertStringStartsWith('p=tls-unique,,', (string) $context->getResponse());
    }

    public function testServerReturnsNullResponseForInitialCall(): void
    {
        $server = new ScramChallenge(true, HashAlgorithm::SHA1);
        $context = $server->challenge();

        self::assertNull($context->getResponse());
        self::assertFalse($context->isComplete());
    }

    public function testServerFirstMessageContainsClientNoncePrefix(): void
    {
        $server = new ScramChallenge(true, HashAlgorithm::SHA1);
        $context = $server->challenge(
            self::CLIENT_FIRST,
            (new ScramOptions())
                ->setNonce(self::SNONCE)
                ->setSalt((string) base64_decode(self::SALT_B64))
                ->setIterations(self::ITERATIONS),
        );

        self::assertSame(self::SERVER_FIRST, $context->getResponse());
        self::assertFalse($context->isComplete());
    }

    public function testServerFinalMessageOnValidProof(): void
    {
        $server = new ScramChallenge(true, HashAlgorithm::SHA1);
        $server->challenge(
            self::CLIENT_FIRST,
            (new ScramOptions())
                ->setNonce(self::SNONCE)
                ->setSalt((string) base64_decode(self::SALT_B64))
                ->setIterations(self::ITERATIONS),
        );
        $context = $server->challenge(
            self::CLIENT_FINAL,
            (new ScramOptions())->setPassword(self::PASSWORD),
        );

        self::assertSame(self::SERVER_FINAL, $context->getResponse());
        self::assertTrue($context->isComplete());
        self::assertTrue($context->isAuthenticated());
    }

    public function testServerFinalMessageOnInvalidProof(): void
    {
        $server = new ScramChallenge(true, HashAlgorithm::SHA1);
        $server->challenge(
            self::CLIENT_FIRST,
            (new ScramOptions())
                ->setNonce(self::SNONCE)
                ->setSalt((string) base64_decode(self::SALT_B64))
                ->setIterations(self::ITERATIONS),
        );
        $context = $server->challenge(
            self::CLIENT_FINAL,
            (new ScramOptions())->setPassword('wrongpassword'),
        );

        self::assertStringStartsWith('e=', (string) $context->getResponse());
        self::assertTrue($context->isComplete());
        self::assertFalse($context->isAuthenticated());
    }

    public function testServerFinalMessageWhenPasswordIsMissing(): void
    {
        $server = new ScramChallenge(true, HashAlgorithm::SHA1);
        $server->challenge(
            self::CLIENT_FIRST,
            (new ScramOptions())
                ->setNonce(self::SNONCE)
                ->setSalt((string) base64_decode(self::SALT_B64))
                ->setIterations(self::ITERATIONS),
        );
        $context = $server->challenge(self::CLIENT_FINAL);

        self::assertSame('e=invalid-proof', $context->getResponse());
        self::assertTrue($context->isComplete());
        self::assertFalse($context->isAuthenticated());
    }

    public function testServerRefusesASecondClientFirstMessage(): void
    {
        $server = new ScramChallenge(true, HashAlgorithm::SHA1);
        $server->challenge(
            self::CLIENT_FIRST,
            (new ScramOptions())->setPassword(self::PASSWORD),
        );

        $this->expectException(SaslException::class);

        $server->challenge(
            'n,,n=other,r=' . self::CNONCE,
            (new ScramOptions())->setPassword(self::PASSWORD),
        );
    }

    public function testServerRefusesAClientFinalMessageBeforeTheClientFirstMessage(): void
    {
        $server = new ScramChallenge(true, HashAlgorithm::SHA1);

        $this->expectException(SaslException::class);

        $server->challenge(
            self::CLIENT_FINAL,
            (new ScramOptions())->setPassword(self::PASSWORD),
        );
    }

    public function testServerRefusesAMessageAfterTheExchangeCompleted(): void
    {
        $server = new ScramChallenge(true, HashAlgorithm::SHA1);
        $server->challenge(
            self::CLIENT_FIRST,
            (new ScramOptions())
                ->setNonce(self::SNONCE)
                ->setSalt((string) base64_decode(self::SALT_B64))
                ->setIterations(self::ITERATIONS),
        );
        $server->challenge(
            self::CLIENT_FINAL,
            (new ScramOptions())->setPassword(self::PASSWORD),
        );

        $this->expectException(SaslException::class);

        $server->challenge(
            self::CLIENT_FINAL,
            (new ScramOptions())->setPassword(self::PASSWORD),
        );
    }

    public function testServerWithAStoredCredentialSendsItsSaltAndIterations(): void
    {
        $context = $this->sha256Server()->challenge(
            self::SHA256_CLIENT_FIRST,
            $this->storedCredentialOptions(),
        );

        self::assertSame(
            self::SHA256_SERVER_FIRST,
            $context->getResponse(),
        );
    }

    public function testServerWithAStoredCredentialAuthenticatesTheRfcVector(): void
    {
        $server = $this->serverAtServerFirstWithAStoredCredential();
        $context = $server->challenge(
            self::SHA256_CLIENT_FINAL,
            (new ScramOptions())->setCredential($this->storedCredential()),
        );

        self::assertSame(
            self::SHA256_SERVER_FINAL,
            $context->getResponse(),
        );
        self::assertTrue($context->isAuthenticated());
    }

    public function testServerWithAStoredCredentialRefusesATamperedProof(): void
    {
        $server = $this->serverAtServerFirstWithAStoredCredential();
        $tampered = str_replace(
            'p=dHzb',
            'p=dHzc',
            self::SHA256_CLIENT_FINAL,
        );
        $context = $server->challenge(
            $tampered,
            (new ScramOptions())->setCredential($this->storedCredential()),
        );

        self::assertSame(
            'e=invalid-proof',
            $context->getResponse(),
        );
        self::assertFalse($context->isAuthenticated());
    }

    public function testServerRefusesAStoredCredentialCombinedWithAPassword(): void
    {
        $this->expectException(SaslException::class);

        $this->sha256Server()->challenge(
            self::SHA256_CLIENT_FIRST,
            $this->storedCredentialOptions()->setPassword('pencil'),
        );
    }

    public function testServerRefusesAStoredCredentialCombinedWithASalt(): void
    {
        $this->expectException(SaslException::class);

        $this->sha256Server()->challenge(
            self::SHA256_CLIENT_FIRST,
            $this->storedCredentialOptions()->setSalt('salt'),
        );
    }

    public function testServerRefusesAStoredCredentialCombinedWithIterations(): void
    {
        $this->expectException(SaslException::class);

        $this->sha256Server()->challenge(
            self::SHA256_CLIENT_FIRST,
            $this->storedCredentialOptions()->setIterations(self::ITERATIONS),
        );
    }

    public function testServerAnswersAnotherPasswordsCredentialAsAnInvalidProof(): void
    {
        $server = $this->sha256Server();
        $fake = ScramCredential::derive(
            HashAlgorithm::SHA256,
            'not the password',
            (string) base64_decode(self::SHA256_SALT_B64),
            self::ITERATIONS,
        );
        $server->challenge(
            self::SHA256_CLIENT_FIRST,
            (new ScramOptions())
                ->setNonce(self::SHA256_SNONCE)
                ->setCredential($fake),
        );
        $context = $server->challenge(
            self::SHA256_CLIENT_FINAL,
            (new ScramOptions())->setCredential($fake),
        );

        self::assertSame(
            'e=invalid-proof',
            $context->getResponse(),
        );
        self::assertFalse($context->isAuthenticated());
    }

    public function testServerAnswersAMissingCredentialAtServerFinalAsAnInvalidProof(): void
    {
        $context = $this->serverAtServerFirstWithAStoredCredential()->challenge(self::SHA256_CLIENT_FINAL);

        self::assertSame(
            'e=invalid-proof',
            $context->getResponse(),
        );
    }

    public function testServerWithAStoredCredentialAnswersAMalformedProofAsAnInvalidProof(): void
    {
        $malformed = (string) preg_replace(
            '/,p=[^,]+$/',
            ',p=not!!valid',
            self::SHA256_CLIENT_FINAL,
        );
        $context = $this->serverAtServerFirstWithAStoredCredential()->challenge(
            $malformed,
            (new ScramOptions())->setCredential($this->storedCredential()),
        );

        self::assertSame(
            'e=invalid-proof',
            $context->getResponse(),
        );
    }

    public function testServerRefusesAnEmptySalt(): void
    {
        $this->expectException(SaslException::class);

        $this->sha256Server()->challenge(
            self::SHA256_CLIENT_FIRST,
            (new ScramOptions())->setSalt(''),
        );
    }

    public function testServerRefusesAStoredCredentialOfAnotherHash(): void
    {
        $this->expectException(SaslException::class);

        $sha1Server = new ScramChallenge(
            true,
            HashAlgorithm::SHA1,
        );

        $sha1Server->challenge(
            self::CLIENT_FIRST,
            $this->storedCredentialOptions(),
        );
    }

    public function testServerRefusesAStoredCredentialThatDiffersFromTheOneItSent(): void
    {
        $server = $this->serverAtServerFirstWithAStoredCredential();

        $this->expectException(SaslException::class);

        $server->challenge(
            self::SHA256_CLIENT_FINAL,
            (new ScramOptions())->setCredential(ScramCredential::derive(
                HashAlgorithm::SHA256,
                'pencil',
                'another salt',
                4096,
            )),
        );
    }

    public function testClientRefusesAStoredCredential(): void
    {
        $this->expectException(SaslException::class);

        $client = new ScramChallenge(
            false,
            HashAlgorithm::SHA256,
        );

        $client->challenge(
            null,
            (new ScramOptions())
                ->setUsername(self::USERNAME)
                ->setCredential($this->storedCredential()),
        );
    }

    public function testClientThrowsExceptionWhenServerIterationCountIsBelowMinimum(): void
    {
        $this->expectException(SaslException::class);

        $this->challenge->challenge(
            null,
            (new ScramOptions())->setUsername(self::USERNAME)->setCnonce(self::CNONCE),
        );
        $this->challenge->challenge(
            'r=' . self::CNONCE . self::SNONCE . ',s=' . self::SALT_B64 . ',i=1',
            (new ScramOptions())->setPassword(self::PASSWORD),
        );
    }

    public function testServerThrowsExceptionWhenSuppliedIterationCountIsZero(): void
    {
        $this->expectException(SaslException::class);

        $server = new ScramChallenge(true, HashAlgorithm::SHA1);
        $server->challenge(
            self::CLIENT_FIRST,
            (new ScramOptions())
                ->setNonce(self::SNONCE)
                ->setSalt((string) base64_decode(self::SALT_B64))
                ->setIterations(0),
        );
    }

    public function testClientThrowsExceptionOnInvalidBase64Salt(): void
    {
        $this->expectException(SaslException::class);

        $this->challenge->challenge(
            null,
            (new ScramOptions())->setUsername(self::USERNAME)->setCnonce(self::CNONCE),
        );
        $this->challenge->challenge(
            'r=' . self::CNONCE . self::SNONCE . ',s=not!!valid!!base64,i=' . self::ITERATIONS,
            (new ScramOptions())->setPassword(self::PASSWORD),
        );
    }

    public function testServerReturnsInvalidProofOnMalformedBase64Proof(): void
    {
        $server = new ScramChallenge(true, HashAlgorithm::SHA1);
        $server->challenge(
            self::CLIENT_FIRST,
            (new ScramOptions())
                ->setNonce(self::SNONCE)
                ->setSalt((string) base64_decode(self::SALT_B64))
                ->setIterations(self::ITERATIONS),
        );
        $tampered = (string) preg_replace('/,p=[^,]+$/', ',p=not!!valid', self::CLIENT_FINAL);
        $context = $server->challenge($tampered, (new ScramOptions())->setPassword(self::PASSWORD));

        self::assertSame('e=invalid-proof', $context->getResponse());
        self::assertFalse($context->isAuthenticated());
    }

    public function testClientThrowsExceptionWhenClientFinalCalledWithoutClientFirst(): void
    {
        $this->expectException(SaslException::class);

        $this->challenge->challenge(
            self::SERVER_FIRST,
            (new ScramOptions())->setPassword(self::PASSWORD),
        );
    }

    public function testClientThrowsExceptionOnInvalidChannelBindingType(): void
    {
        $this->expectException(SaslException::class);

        $plusChallenge = new ScramChallenge(false, HashAlgorithm::SHA256, true);
        $plusChallenge->challenge(
            null,
            (new ScramOptions())->setUsername(self::USERNAME)->setCnonce(self::CNONCE)->setCbindType('invalid,,type'),
        );
    }

    public function testClientThrowsExceptionWhenServerIterationCountExceedsMaximum(): void
    {
        $this->expectException(SaslException::class);

        $this->challenge->challenge(
            null,
            (new ScramOptions())->setUsername(self::USERNAME)->setCnonce(self::CNONCE),
        );
        $this->challenge->challenge(
            'r=' . self::CNONCE . self::SNONCE . ',s=' . self::SALT_B64 . ',i=1000001',
            (new ScramOptions())->setPassword(self::PASSWORD),
        );
    }

    public function testServerThrowsExceptionWhenSuppliedIterationCountExceedsMaximum(): void
    {
        $this->expectException(SaslException::class);

        $server = new ScramChallenge(true, HashAlgorithm::SHA1);
        $server->challenge(
            self::CLIENT_FIRST,
            (new ScramOptions())
                ->setNonce(self::SNONCE)
                ->setSalt((string) base64_decode(self::SALT_B64))
                ->setIterations(1000001),
        );
    }

    public function testClientThrowsExceptionOnEmptyCnonce(): void
    {
        $this->expectException(SaslException::class);

        $this->challenge->challenge(
            null,
            (new ScramOptions())->setUsername(self::USERNAME)->setCnonce(''),
        );
    }

    public function testServerRefusesABindingValueThatDoesNotEchoTheGs2Header(): void
    {
        $context = $this->serverFinalFor(
            self::server(),
            'n,,',
            $this->clientFinalFor('y,,'),
            new ScramOptions(),
        );

        self::assertSame(
            'e=channel-bindings-dont-match',
            $context->getResponse(),
        );
        self::assertFalse($context->isAuthenticated());
    }

    public function testServerRefusesABindingRequestOnAMechanismWithoutBinding(): void
    {
        $context = $this->serverFinalFor(
            self::server(),
            'p=tls-unique,,',
            $this->clientFinalFor(
                'p=tls-unique,,',
                'data',
            ),
            (new ScramOptions())
                ->setCbindType('tls-unique')
                ->setCbindData('data'),
        );

        self::assertSame(
            'e=channel-binding-not-supported',
            $context->getResponse(),
        );
    }

    public function testServerRefusesTheYFlagWhenItCanBindTheChannel(): void
    {
        $context = $this->serverFinalFor(
            self::server(),
            'y,,',
            $this->clientFinalFor('y,,'),
            (new ScramOptions())
                ->setCbindType('tls-server-end-point')
                ->setCbindData('data'),
        );

        self::assertSame(
            'e=server-does-support-channel-binding',
            $context->getResponse(),
        );
    }

    public function testServerAcceptsTheYFlagWhenItCannotBindTheChannel(): void
    {
        $context = $this->serverFinalFor(
            self::server(),
            'y,,',
            $this->clientFinalFor('y,,'),
            new ScramOptions(),
        );

        self::assertTrue($context->isAuthenticated());
    }

    public function testBindingServerRefusesAClientThatDeclinesBinding(): void
    {
        $context = $this->serverFinalFor(
            self::bindingServer(),
            'n,,',
            $this->clientFinalFor('n,,'),
            (new ScramOptions())
                ->setCbindType('tls-server-end-point')
                ->setCbindData('data'),
        );

        self::assertSame(
            'e=channel-bindings-dont-match',
            $context->getResponse(),
        );
    }

    public function testBindingServerRefusesABindingTypeItHasNoDataFor(): void
    {
        $context = $this->serverFinalFor(
            self::bindingServer(),
            'p=tls-unique,,',
            $this->clientFinalFor(
                'p=tls-unique,,',
                'data',
            ),
            (new ScramOptions())
                ->setCbindType('tls-server-end-point')
                ->setCbindData('data'),
        );

        self::assertSame(
            'e=unsupported-channel-binding-type',
            $context->getResponse(),
        );
    }

    public function testBindingServerRefusesDataFromAnotherChannel(): void
    {
        $context = $this->serverFinalFor(
            self::bindingServer(),
            'p=tls-server-end-point,,',
            $this->clientFinalFor(
                'p=tls-server-end-point,,',
                'relayed',
            ),
            (new ScramOptions())
                ->setCbindType('tls-server-end-point')
                ->setCbindData('data'),
        );

        self::assertSame(
            'e=channel-bindings-dont-match',
            $context->getResponse(),
        );
    }

    public function testServerJudgesTheBindingBeforeKnowingWhetherTheUserHasAPassword(): void
    {
        $server = self::server();
        $server->challenge(
            'n,,n=user,r=' . self::CNONCE,
            (new ScramOptions())
                ->setNonce(self::SNONCE)
                ->setSalt((string) base64_decode(self::SALT_B64))
                ->setIterations(self::ITERATIONS),
        );

        self::assertSame(
            'e=channel-bindings-dont-match',
            $server->challenge($this->clientFinalFor('y,,'))->getResponse(),
        );
    }

    public function testBindingServerWithoutDataRefusesTheYFlag(): void
    {
        $context = $this->serverFinalFor(
            self::bindingServer(),
            'y,,',
            $this->clientFinalFor('y,,'),
            new ScramOptions(),
        );

        self::assertSame(
            'e=channel-bindings-dont-match',
            $context->getResponse(),
        );
    }

    public function testBindingServerWithoutDataRefusesABindingRequest(): void
    {
        $context = $this->serverFinalFor(
            self::bindingServer(),
            'p=tls-server-end-point,,',
            $this->clientFinalFor(
                'p=tls-server-end-point,,',
                'data',
            ),
            new ScramOptions(),
        );

        self::assertSame(
            'e=channel-binding-not-supported',
            $context->getResponse(),
        );
    }

    public function testBindingServerWithEmptyDataRefusesABindingRequest(): void
    {
        $context = $this->serverFinalFor(
            self::bindingServer(),
            'p=tls-server-end-point,,',
            $this->clientFinalFor('p=tls-server-end-point,,'),
            (new ScramOptions())
                ->setCbindType('tls-server-end-point')
                ->setCbindData(''),
        );

        self::assertFalse($context->isAuthenticated());
        self::assertSame(
            'e=channel-binding-not-supported',
            $context->getResponse(),
        );
    }

    public function testServerWithBindingDataAcceptsAClientThatCannotBind(): void
    {
        $context = $this->serverFinalFor(
            self::server(),
            'n,,',
            $this->clientFinalFor('n,,'),
            (new ScramOptions())
                ->setCbindType('tls-server-end-point')
                ->setCbindData('data'),
        );

        self::assertTrue($context->isAuthenticated());
    }

    public function testServerAuthenticatesAClientFirstCarryingAnAuthzid(): void
    {
        $context = $this->serverFinalFor(
            self::server(),
            'n,a=admin,',
            $this->clientFinalFor('n,a=admin,'),
            new ScramOptions(),
        );

        self::assertTrue($context->isAuthenticated());
        self::assertSame(
            'admin',
            $context->get(SaslContext::AUTHZID),
        );
    }

    public function testServerIncludesClientFinalExtensionsInWhatTheProofCovers(): void
    {
        $context = $this->serverFinalFor(
            self::server(),
            'n,,',
            $this->clientFinalFor(
                'n,,',
                extensions: ',x=optional',
            ),
            new ScramOptions(),
        );

        self::assertTrue($context->isAuthenticated());
    }

    public function testServerRefusesAnExtensionTheProofDoesNotCover(): void
    {
        $context = $this->serverFinalFor(
            self::server(),
            'n,,',
            str_replace(
                ',p=',
                ',x=injected,p=',
                $this->clientFinalFor('n,,'),
            ),
            new ScramOptions(),
        );

        self::assertFalse($context->isAuthenticated());
    }

    public function testServerRefusesAnAttributeAfterTheProof(): void
    {
        $this->expectException(SaslException::class);

        $this->serverFinalFor(
            self::server(),
            'n,,',
            $this->clientFinalFor('n,,') . ',x=injected',
            new ScramOptions(),
        );
    }

    public function testBindingServerRefusesDataSuppliedWithoutItsType(): void
    {
        $this->expectException(SaslException::class);
        $this->expectExceptionMessage('Channel binding data was supplied without its channel binding type.');

        $this->serverFinalFor(
            self::bindingServer(),
            'p=tls-server-end-point,,',
            $this->clientFinalFor(
                'p=tls-server-end-point,,',
                'data',
            ),
            (new ScramOptions())->setCbindData('data'),
        );
    }

    public function testChannelBindingClientServerRoundTrip(): void
    {
        $client = new ScramChallenge(
            false,
            HashAlgorithm::SHA256,
            true,
        );
        $server = new ScramChallenge(
            true,
            HashAlgorithm::SHA256,
            true,
        );

        $clientFirst = $client->challenge(
            null,
            (new ScramOptions())
                ->setUsername(self::USERNAME)
                ->setCbindType('tls-server-end-point'),
        )->getResponse();
        $serverFirst = $server->challenge((string) $clientFirst)->getResponse();
        $clientFinal = $client->challenge(
            (string) $serverFirst,
            (new ScramOptions())
                ->setPassword(self::PASSWORD)
                ->setCbindData('data'),
        )->getResponse();
        $serverContext = $server->challenge(
            (string) $clientFinal,
            (new ScramOptions())
                ->setPassword(self::PASSWORD)
                ->setCbindType('tls-server-end-point')
                ->setCbindData('data'),
        );

        self::assertTrue($serverContext->isAuthenticated());
        self::assertTrue($client->challenge($serverContext->getResponse())->isAuthenticated());
    }

    public function testFullClientServerRoundTrip(): void
    {
        $client = new ScramChallenge(false, HashAlgorithm::SHA256);
        $server = new ScramChallenge(true, HashAlgorithm::SHA256);

        $clientFirst = $client->challenge(
            null,
            (new ScramOptions())->setUsername(self::USERNAME),
        )->getResponse();
        self::assertNotNull($clientFirst);

        $serverFirst = $server->challenge($clientFirst)->getResponse();
        self::assertNotNull($serverFirst);

        $clientFinal = $client->challenge(
            $serverFirst,
            (new ScramOptions())->setPassword(self::PASSWORD),
        )->getResponse();
        self::assertNotNull($clientFinal);

        $serverContext = $server->challenge(
            $clientFinal,
            (new ScramOptions())->setPassword(self::PASSWORD),
        );
        $serverFinal = $serverContext->getResponse();
        self::assertStringStartsWith('v=', (string) $serverFinal);
        self::assertTrue($serverContext->isAuthenticated());

        $clientContext = $client->challenge($serverFinal);
        self::assertTrue($clientContext->isComplete());
        self::assertTrue($clientContext->isAuthenticated());
    }

    private function clientAtClientFinal(): void
    {
        $this->challenge->challenge(
            null,
            (new ScramOptions())->setUsername(self::USERNAME)->setCnonce(self::CNONCE),
        );
        $this->challenge->challenge(
            self::SERVER_FIRST,
            (new ScramOptions())->setPassword(self::PASSWORD),
        );
    }

    private static function bindingClient(): ScramChallenge
    {
        return new ScramChallenge(
            false,
            HashAlgorithm::SHA1,
            true,
        );
    }

    private static function server(): ScramChallenge
    {
        return new ScramChallenge(
            true,
            HashAlgorithm::SHA1,
        );
    }

    private static function bindingServer(): ScramChallenge
    {
        return new ScramChallenge(
            true,
            HashAlgorithm::SHA1,
            true,
        );
    }

    /**
     * Runs the RFC 5802 vector exchange on the server with the given GS2 header and client-final-message.
     */
    private function serverFinalFor(
        ScramChallenge $server,
        string $gs2Header,
        string $clientFinal,
        ScramOptions $finalOptions,
    ): SaslContext {
        $server->challenge(
            $gs2Header . 'n=user,r=' . self::CNONCE,
            (new ScramOptions())
                ->setNonce(self::SNONCE)
                ->setSalt((string) base64_decode(self::SALT_B64))
                ->setIterations(self::ITERATIONS),
        );

        return $server->challenge(
            $clientFinal,
            $finalOptions->setPassword(self::PASSWORD),
        );
    }

    /**
     * A client-final-message with a valid proof over the RFC 5802 vector, binding the given GS2 header and data.
     */
    private function clientFinalFor(
        string $gs2Header,
        string $cbindData = '',
        string $extensions = '',
    ): string {
        $nonce = self::CNONCE . self::SNONCE;
        $withoutProof = 'c=' . base64_encode($gs2Header . $cbindData) . ',r=' . $nonce . $extensions;
        $authMessage = 'n=user,r=' . self::CNONCE . ',' . self::SERVER_FIRST . ',' . $withoutProof;
        $saltedPassword = hash_pbkdf2(
            'sha1',
            self::PASSWORD,
            (string) base64_decode(self::SALT_B64),
            self::ITERATIONS,
            0,
            true,
        );
        $clientKey = hash_hmac(
            'sha1',
            'Client Key',
            $saltedPassword,
            true,
        );
        $clientSignature = hash_hmac(
            'sha1',
            $authMessage,
            sha1(
                $clientKey,
                true,
            ),
            true,
        );

        return $withoutProof . ',p=' . base64_encode($clientKey ^ $clientSignature);
    }

    private function storedCredential(): ScramCredential
    {
        return ScramCredential::derive(
            HashAlgorithm::SHA256,
            self::PASSWORD,
            (string) base64_decode(self::SHA256_SALT_B64),
            self::ITERATIONS,
        );
    }

    private function storedCredentialOptions(): ScramOptions
    {
        return (new ScramOptions())
            ->setNonce(self::SHA256_SNONCE)
            ->setCredential($this->storedCredential());
    }

    private function sha256Server(): ScramChallenge
    {
        return new ScramChallenge(
            true,
            HashAlgorithm::SHA256,
        );
    }

    private function serverAtServerFirstWithAStoredCredential(): ScramChallenge
    {
        $server = $this->sha256Server();
        $server->challenge(
            self::SHA256_CLIENT_FIRST,
            $this->storedCredentialOptions(),
        );

        return $server;
    }
}
