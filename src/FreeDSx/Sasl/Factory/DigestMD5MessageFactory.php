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

namespace FreeDSx\Sasl\Factory;

use FreeDSx\Sasl\Exception\SaslException;
use FreeDSx\Sasl\Message;

/**
 * The DIGEST-MD5 Message Factory.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class DigestMD5MessageFactory implements MessageFactoryInterface
{
    use NonceTrait;

    /**
     * The only quality of protection supported, which is authentication without a security layer.
     */
    private const QOP = 'auth';

    /**
     * Per the RFC:
     *
     *   It is RECOMMENDED that it contain at least 64 bits of entropy
     *
     * Byte length represented here. Bumping it up quite a bit from the recommendation. Can be controlled via an option.
     */
    private const NONCE_SIZE = 32;

    public function create(
        DigestMD5MessageType $type,
        array $options = [],
        ?Message $received = null,
    ): Message {
        return match (true) {
            $type === DigestMD5MessageType::CLIENT_RESPONSE && $received !== null
                => $this->generateClientResponse($options, $received),
            $type === DigestMD5MessageType::SERVER_RESPONSE
                => $this->generateServerResponse($options),
            $type === DigestMD5MessageType::SERVER_CHALLENGE
                => $this->generateServerChallenge($options),
            default => throw new SaslException(
                'Unable to generate message. Unrecognized message type / received message combination.',
            ),
        };
    }

    /**
     * @param array<string, mixed> $options
     *
     * @throws SaslException
     */
    private function generateServerChallenge(array $options): Message
    {
        $challenge = new Message();
        $nonceSize = is_int($options['nonce_size'] ?? null) ? $options['nonce_size'] : self::NONCE_SIZE;
        $challenge->set('algorithm', 'md5-sess');
        $challenge->set('nonce', $options['nonce'] ?? $this->generateNonce($nonceSize));
        $challenge->set('qop', [self::QOP]);
        $challenge->set('realm', $options['realm'] ?? $_SERVER['USERDOMAIN'] ?? gethostname());
        $challenge->set('charset', 'utf-8');

        return $challenge;
    }

    /**
     * @param array<string, mixed> $options
     *
     * @throws SaslException
     */
    private function generateServerResponse(array $options): Message
    {
        $rspAuth = $options['rspauth'] ?? null;
        if ($rspAuth === null) {
            throw new SaslException('The server response must include the rspauth value.');
        }

        return new Message(['rspauth' => $rspAuth]);
    }

    /**
     * @param array<string, mixed> $options
     *
     * @throws SaslException
     */
    private function generateClientResponse(
        array $options,
        Message $challenge,
    ): Message {
        $this->validateQopIsOffered($challenge);
        $response = new Message();

        $response->set('algorithm', 'md5-sess');
        $response->set('nonce', $challenge->get('nonce'));
        $cnNonceSize = is_int($options['nonce_size'] ?? null) ? $options['nonce_size'] : self::NONCE_SIZE;
        $response->set('cnonce', $options['cnonce'] ?? $this->generateNonce($cnNonceSize));
        $response->set('nc', $options['nc'] ?? 1);
        $response->set('qop', self::QOP);
        $response->set('username', $options['username'] ?? $this->getCurrentUser());
        $response->set('realm', $options['realm'] ?? $this->getRealmFromChallenge($challenge));
        $response->set('digest-uri', $options['digest-uri'] ?? $this->getDigestUri($options, $response));

        return $response;
    }

    /**
     * @param array<string, mixed> $options
     *
     * @throws SaslException
     */
    private function getDigestUri(
        array $options,
        Message $response,
    ): string {
        if (!isset($options['service'])) {
            throw new SaslException('If you do not supply a digest-uri, you must specify a service.');
        }

        return sprintf(
            '%s/%s',
            is_string($options['service'] ?? null) ? $options['service'] : '',
            $response->getString('realm'),
        );
    }

    /**
     * @throws SaslException
     */
    private function validateQopIsOffered(Message $challenge): void
    {
        $available = $challenge->getStringArray('qop') ?? [];
        /* Per the RFC: This directive is optional; if not present it defaults to "auth". */
        if (count($available) === 0 || in_array(self::QOP, $available, true)) {
            return;
        }

        throw new SaslException(sprintf(
            'The server requires a security layer, which is not supported. Available qop values are: %s',
            implode(', ', $available),
        ));
    }

    /**
     * @throws SaslException
     */
    private function getCurrentUser(): string
    {
        if (is_string($_SERVER['USERNAME'] ?? null)) {
            return $_SERVER['USERNAME'];
        }
        if (is_string($_SERVER['USER'] ?? null)) {
            return $_SERVER['USER'];
        }

        throw new SaslException('Unable to determine a username for the response. You must supply a username.');
    }

    /**
     * Only populate if one realm is provided in the challenge. If more than one exists then the client must supply this.
     *
     * @throws SaslException
     */
    private function getRealmFromChallenge(Message $challenge): string
    {
        return $challenge->getStringOrFail(
            'realm',
            'Unable to determine a realm for the response.',
        );
    }
}
