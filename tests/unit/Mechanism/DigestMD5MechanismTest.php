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

use FreeDSx\Sasl\Challenge\DigestMD5Challenge;
use FreeDSx\Sasl\Exception\SaslException;
use FreeDSx\Sasl\Mechanism\DigestMD5Mechanism;
use FreeDSx\Sasl\Mechanism\MechanismName;
use FreeDSx\Sasl\Message;
use PHPUnit\Framework\TestCase;

final class DigestMD5MechanismTest extends TestCase
{
    private DigestMD5Mechanism $mech;

    protected function setUp(): void
    {
        $this->mech = new DigestMD5Mechanism();
    }

    public function testToString(): void
    {
        self::assertSame('DIGEST-MD5', (string) $this->mech);
    }

    public function testSecurityStrength(): void
    {
        $strength = $this->mech->securityStrength();

        self::assertFalse($strength->supportsPrivacy());
        self::assertFalse($strength->supportsIntegrity());
        self::assertTrue($strength->supportsAuth());
        self::assertFalse($strength->isPlainTextAuth());
        self::assertSame(0, $strength->maxKeySize());
    }

    public function testSecurityThrowsAnException(): void
    {
        $this->expectException(SaslException::class);

        $this->mech->securityLayer();
    }

    public function testChallenge(): void
    {
        self::assertInstanceOf(DigestMD5Challenge::class, $this->mech->challenge());
    }

    public function testGetName(): void
    {
        self::assertSame(MechanismName::DIGEST_MD5, $this->mech->getName());
    }

    public function testComputeResponse(): void
    {
        $challenge = new Message([
            'nonce' => 'OA6MG9tEQGm2hh',
            'realm' => 'elwood.innosoft.com',
            'qop' => ['auth'],
            'charset' => 'utf-8',
            'algorithm' => 'md5-sess',
        ]);
        $response = new Message([
            'username' => 'chris',
            'realm' => 'elwood.innosoft.com',
            'nonce' => 'OA6MG9tEQGm2hh',
            'cnonce' => 'OA6MHXh6VqTrRk',
            'nc' => 1,
            'qop' => 'auth',
            'digest-uri' => 'imap/elwood.innosoft.com',
        ]);

        self::assertSame(
            'd388dad90d4bbd760a152321f2143af7',
            DigestMD5Mechanism::computeResponse(
                'secret',
                $challenge,
                $response,
            ),
        );
    }

    public function testComputeResponseRefusesAQopWithASecurityLayer(): void
    {
        $this->expectException(SaslException::class);

        DigestMD5Mechanism::computeResponse(
            'secret',
            new Message(['nonce' => 'foo']),
            new Message(['qop' => 'auth-int']),
        );
    }

    public function testComputeA1(): void
    {
        $challenge = new Message([
            'nonce' => 'iIAIQH05uQvpZmm2XR+ih3dDV3zuTidxtMO3PsFGRSI=',
            'realm' => 'huh-sys',
            'qop' => ['auth', 'auth-int', 'auth-conf'],
            'cipher' => ['rc4-40', 'rc4-56', 'rc4', 'des', '3des'],
            'maxbuf' => '65536',
            'charset' => 'utf-8',
            'algorithm' => 'md5-sess',
        ]);
        $response = new Message([
            'username' => 'WillifoA',
            'realm' => 'huh-sys',
            'nonce' => 'iIAIQH05uQvpZmm2XR+ih3dDV3zuTidxtMO3PsFGRSI=',
            'cnonce' => 'jSo4loL8WWrHo50BImsqjSRBKMAoXDDXrjNGCfY2v+Q=',
            'nc' => 1,
            'qop' => 'auth-conf',
            'cipher' => 'rc4',
            'maxbuf' => '16777215',
            'digest-uri' => 'ldap/huh-sys',
        ]);

        self::assertSame(
            'c951ca891eaedcf85e8c6c9d8763406d',
            DigestMD5Mechanism::computeA1('Password1', $challenge, $response),
        );
    }
}
