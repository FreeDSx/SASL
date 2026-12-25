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

use FreeDSx\Sasl\Challenge\ChallengeInterface;
use FreeDSx\Sasl\Exception\SaslException;
use FreeDSx\Sasl\Mechanism\MechanismName;
use FreeDSx\Sasl\Options\DigestMD5Options;
use FreeDSx\Sasl\Sasl;
use FreeDSx\Sasl\SaslContext;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class DigestMD5ExchangeTest extends TestCase
{
    private Sasl $sasl;

    protected function setUp(): void
    {
        $this->sasl = new Sasl();
    }

    #[DataProvider('rfcExamples')]
    public function testClientCompletesTheRfcExample(
        string $service,
        string $nonce,
        string $cnonce,
        string $response,
        string $rspauth,
    ): void {
        $options = $this->rfcOptions(
            $service,
            $cnonce,
        );
        $client = $this->sasl->get(MechanismName::DIGEST_MD5)->challenge();

        $clientResponse = $client->challenge(
            $this->rfcChallenge($nonce),
            $options,
        )->getResponse();
        $context = $client->challenge(
            'rspauth=' . $rspauth,
            $options,
        );

        self::assertStringContainsString(
            'response=' . $response,
            (string) $clientResponse,
        );
        self::assertTrue($context->isComplete());
        self::assertTrue($context->isAuthenticated());
    }

    public function testClientRefusesAServerThatDoesNotKnowThePassword(): void
    {
        $options = $this->rfcOptions(
            'imap',
            'OA6MHXh6VqTrRk',
        );
        $client = $this->sasl->get(MechanismName::DIGEST_MD5)->challenge();
        $client->challenge(
            $this->rfcChallenge('OA6MG9tEQGm2hh'),
            $options,
        );

        $this->expectException(SaslException::class);

        $client->challenge(
            'rspauth=' . str_repeat('0', 32),
            $options,
        );
    }

    public function testBothSidesAuthenticateEachOther(): void
    {
        $clientOptions = (new DigestMD5Options())
            ->setUsername('user')
            ->setPassword('secret')
            ->setHost('ldap.example.com');
        $client = $this->sasl->get(MechanismName::DIGEST_MD5)->challenge();
        $server = $this->sasl->get(MechanismName::DIGEST_MD5)->challenge(serverMode: true);

        $serverContext = $this->answerServer(
            $client,
            $server,
            $clientOptions,
        );
        $clientContext = $client->challenge(
            $serverContext->getResponse(),
            $clientOptions,
        );

        self::assertTrue($serverContext->isAuthenticated());
        self::assertTrue($clientContext->isAuthenticated());
    }

    public function testServerRefusesAWrongPassword(): void
    {
        $serverContext = $this->answerServer(
            $this->sasl->get(MechanismName::DIGEST_MD5)->challenge(),
            $this->sasl->get(MechanismName::DIGEST_MD5)->challenge(serverMode: true),
            (new DigestMD5Options())->setUsername('user')->setPassword('wrong'),
        );

        self::assertTrue($serverContext->isComplete());
        self::assertFalse($serverContext->isAuthenticated());
        self::assertNull($serverContext->getResponse());
    }

    public function testServerRefusesASecondLoginOnTheSameExchange(): void
    {
        $serverOptions = (new DigestMD5Options())
            ->setPassword('secret')
            ->setRealm('example.com');
        $server = $this->sasl->get(MechanismName::DIGEST_MD5)->challenge(serverMode: true);
        $serverChallenge = $server->challenge(
            null,
            $serverOptions,
        )->getResponse();
        $validResponse = $this->sasl->get(MechanismName::DIGEST_MD5)->challenge()->challenge(
            $serverChallenge,
            (new DigestMD5Options())->setUsername('user')->setPassword('secret'),
        )->getResponse();
        $invalidResponse = $this->sasl->get(MechanismName::DIGEST_MD5)->challenge()->challenge(
            $serverChallenge,
            (new DigestMD5Options())->setUsername('root')->setPassword('wrong'),
        )->getResponse();

        $serverContext = $server->challenge(
            $validResponse,
            $serverOptions,
        );
        self::assertTrue($serverContext->isAuthenticated());

        $this->expectException(SaslException::class);
        $this->expectExceptionMessage('already complete');

        $server->challenge(
            $invalidResponse,
            $serverOptions,
        );
    }

    public function testClientAcceptsAQopListWithWhitespace(): void
    {
        $response = $this->sasl->get(MechanismName::DIGEST_MD5)->challenge()->challenge(
            'realm="example.com",nonce="OA6MG9tEQGm2hh",qop="auth-int, auth",algorithm=md5-sess,charset=utf-8',
            (new DigestMD5Options())->setUsername('user')->setPassword('secret')->setHost('ldap.example.com'),
        )->getResponse();

        self::assertStringContainsString(
            'qop=auth,',
            (string) $response,
        );
    }

    public function testClientUsesAuthWhenTheServerOmitsTheQop(): void
    {
        $response = $this->sasl->get(MechanismName::DIGEST_MD5)->challenge()->challenge(
            'realm="example.com",nonce="OA6MG9tEQGm2hh",algorithm=md5-sess,charset=utf-8',
            (new DigestMD5Options())->setUsername('user')->setPassword('secret')->setHost('ldap.example.com'),
        )->getResponse();

        self::assertStringContainsString(
            'qop=auth,',
            (string) $response,
        );
    }

    private function answerServer(
        ChallengeInterface $client,
        ChallengeInterface $server,
        DigestMD5Options $clientOptions,
    ): SaslContext {
        $serverOptions = (new DigestMD5Options())
            ->setPassword('secret')
            ->setRealm('example.com');
        $clientResponse = $client->challenge(
            $server->challenge(
                null,
                $serverOptions,
            )->getResponse(),
            $clientOptions,
        )->getResponse();

        return $server->challenge(
            $clientResponse,
            $serverOptions,
        );
    }

    /**
     * @return array<string, array{string, string, string, string, string}>
     */
    public static function rfcExamples(): array
    {
        return [
            'IMAP' => [
                'imap',
                'OA6MG9tEQGm2hh',
                'OA6MHXh6VqTrRk',
                'd388dad90d4bbd760a152321f2143af7',
                'ea40f60335c427b5527b84dbabcdfffd',
            ],
            'ACAP' => [
                'acap',
                'OA9BSXrbuRhWay',
                'OA9BSuZWMSpW8m',
                '6084c6db3fede7352c551284490fd0fc',
                '2f0b3d7c3c2e486600ef710726aa2eae',
            ],
        ];
    }

    private function rfcChallenge(string $nonce): string
    {
        return 'realm="elwood.innosoft.com",nonce="' . $nonce . '",qop="auth",algorithm=md5-sess,charset=utf-8';
    }

    private function rfcOptions(
        string $service,
        string $cnonce,
    ): DigestMD5Options {
        return (new DigestMD5Options())
            ->setUsername('chris')
            ->setPassword('secret')
            ->setService($service)
            ->setHost('elwood.innosoft.com')
            ->setCnonce($cnonce);
    }
}
