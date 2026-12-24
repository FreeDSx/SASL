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

use FreeDSx\Sasl\Challenge\DigestMD5Challenge;
use FreeDSx\Sasl\Encoder\DigestMD5Encoder;
use FreeDSx\Sasl\Exception\SaslException;
use FreeDSx\Sasl\Message;
use FreeDSx\Sasl\Options\DigestMD5Options;
use FreeDSx\Sasl\SaslContext;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class DigestMD5ChallengeTest extends TestCase
{
    private const CLIENT_RESPONSE = 'charset=utf-8,username="chris",realm="elwood.innosoft.com",'
        . 'nonce="OA6MG9tEQGm2hh",nc=00000001,cnonce="OA6MHXh6VqTrRk",digest-uri="imap/elwood.innosoft.com",'
        . 'response=d388dad90d4bbd760a152321f2143af7,qop=auth';

    private DigestMD5Challenge $challenge;

    private DigestMD5Encoder $encoder;

    private string $challengeData;

    private string $rspAuthData;

    protected function setUp(): void
    {
        $this->challenge = new DigestMD5Challenge();
        $this->encoder = new DigestMD5Encoder();
        $this->challengeData = (string) hex2bin('6e6f6e63653d225a7a6b307578374b674f56506d4e37644c6f66476d394b714e6573626e43585263494151536d787551456b3d222c7265616c6d3d226875682d737973222c716f703d22617574682c617574682d696e742c617574682d636f6e66222c6369706865723d227263342d34302c7263342d35362c7263342c6465732c33646573222c6d61786275663d36353533362c636861727365743d7574662d382c616c676f726974686d3d6d64352d73657373');
        $this->rspAuthData = (string) hex2bin('727370617574683d3333323832383833643136316261376337656631616166633337666162393438');
    }

    public function testThatClientResponseIsGeneratedFromChallenge(): void
    {
        $response = $this->encoder->decode(
            (string) $this->challenge->challenge(
                $this->challengeData,
                (new DigestMD5Options())->setUsername('foo'),
            )->getResponse(),
            (new SaslContext())->setIsServerMode(true),
        );

        self::assertSame('auth', $response->get('qop'));
        self::assertNotEmpty($response->get('response'), 'The response value is empty.');
    }

    public function testThatClientResponseUsesSpecificHostForDigestUriIfRequested(): void
    {
        $response = $this->encoder->decode(
            (string) $this->challenge->challenge(
                $this->challengeData,
                (new DigestMD5Options())->setUsername('foo')->setHost('foo.bar.local'),
            )->getResponse(),
            (new SaslContext())->setIsServerMode(true),
        );

        self::assertSame('ldap/foo.bar.local', $response->get('digest-uri'));
    }

    #[DataProvider('securityLayerOptions')]
    public function testARequestForASecurityLayerIsRefused(
        bool $isServerMode,
        DigestMD5Options $options,
    ): void {
        $this->expectException(SaslException::class);
        $this->expectExceptionMessage('does not support a security layer');

        (new DigestMD5Challenge($isServerMode))->challenge(
            null,
            $options,
        );
    }

    /**
     * @return array<string, array{bool, DigestMD5Options}>
     */
    public static function securityLayerOptions(): array
    {
        return [
            'client integrity' => [false, (new DigestMD5Options())->setUseIntegrity(true)],
            'client privacy' => [false, (new DigestMD5Options())->setUsePrivacy(true)],
            'server integrity' => [true, (new DigestMD5Options())->setUseIntegrity(true)],
            'server privacy' => [true, (new DigestMD5Options())->setUsePrivacy(true)],
        ];
    }

    public function testClientRefusesAServerWhoseRspauthDoesNotMatch(): void
    {
        $this->challenge->challenge($this->challengeData);

        $this->expectException(SaslException::class);

        $this->challenge->challenge($this->rspAuthData);
    }

    public function testAnExceptionIsThrownIfTheRspauthIsReceivedOutOfOrder(): void
    {
        $this->expectException(SaslException::class);

        $this->challenge->challenge($this->rspAuthData);
    }

    public function testGenerateServerChallengeForClientInServerMode(): void
    {
        $serverChallenge = new DigestMD5Challenge(true);
        $challenge = $this->encoder->decode(
            (string) $serverChallenge->challenge()->getResponse(),
            new SaslContext(),
        );

        self::assertSame(['auth'], $challenge->get('qop'));
        self::assertNotEmpty($challenge->get('nonce'), 'The nonce must be generated.');
    }

    public function testServerModeWithNoIssuedChallengeDoesNotAuthenticate(): void
    {
        $serverChallenge = new DigestMD5Challenge(true);

        // A client response sent before the server issued its nonce.
        $clientResponse = $this->encoder->encode(
            new Message([
                'username' => 'foo',
                'realm' => '',
                'nonce' => 'x',
                'cnonce' => str_repeat('a', 14),
                'nc' => '00000001',
                'qop' => 'auth',
                'digest-uri' => 'ldap/host',
                'response' => str_repeat('a', 32),
            ]),
            new SaslContext(),
        );

        $context = $serverChallenge->challenge(
            $clientResponse,
            (new DigestMD5Options())->setPassword('bar'),
        );

        self::assertFalse($context->isAuthenticated());
    }

    #[DataProvider('completedExchanges')]
    public function testServerRefusesAnyMessageOnceTheExchangeIsComplete(
        string $password,
        bool $isAuthenticated,
        ?string $received,
    ): void {
        $options = (new DigestMD5Options())
            ->setPassword($password)
            ->setNonce('OA6MG9tEQGm2hh')
            ->setRealm('elwood.innosoft.com');
        $server = new DigestMD5Challenge(true);
        $server->challenge(
            null,
            $options,
        );
        $context = $server->challenge(
            self::CLIENT_RESPONSE,
            $options,
        );
        self::assertSame(
            $isAuthenticated,
            $context->isAuthenticated(),
        );

        $this->expectException(SaslException::class);
        $this->expectExceptionMessage('already complete');

        $server->challenge(
            $received,
            $options,
        );
    }

    /**
     * @return array<string, array{string, bool, ?string}>
     */
    public static function completedExchanges(): array
    {
        return [
            'another response after a success' => ['secret', true, self::CLIENT_RESPONSE],
            'a new challenge after a success' => ['secret', true, null],
            'another response after a failure' => ['wrong', false, self::CLIENT_RESPONSE],
        ];
    }

    public function testIsCompleteIsNotTrueUntilTheRspauthIsProcessed(): void
    {
        $options = (new DigestMD5Options())
            ->setUsername('chris')
            ->setPassword('secret')
            ->setService('imap')
            ->setHost('elwood.innosoft.com')
            ->setCnonce('OA6MHXh6VqTrRk');

        $context = $this->challenge->challenge(
            'realm="elwood.innosoft.com",nonce="OA6MG9tEQGm2hh",qop="auth",algorithm=md5-sess,charset=utf-8',
            $options,
        );
        self::assertFalse($context->isComplete());

        $context = $this->challenge->challenge(
            'rspauth=ea40f60335c427b5527b84dbabcdfffd',
            $options,
        );
        self::assertTrue($context->isComplete());
    }
}
