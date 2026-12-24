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

namespace FreeDSx\Sasl\Challenge;

use FreeDSx\Sasl\Encoder\PlainEncoder;
use FreeDSx\Sasl\Exception\SaslException;
use FreeDSx\Sasl\Message;
use FreeDSx\Sasl\Options\ChallengeOptionsInterface;
use FreeDSx\Sasl\Options\PlainOptions;
use FreeDSx\Sasl\SaslContext;
use SensitiveParameter;

/**
 * The PLAIN challenge / response class.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class PlainChallenge implements ChallengeInterface
{
    use ResolvesOptionsTrait;

    private PlainEncoder $encoder;

    private SaslContext $context;

    public function __construct(bool $isServerMode = false)
    {
        $this->encoder = new PlainEncoder();
        $this->context = new SaslContext();
        $this->context->setIsServerMode($isServerMode);
    }

    public function challenge(
        #[SensitiveParameter]
        ?string $received = null,
        ?ChallengeOptionsInterface $options = null,
    ): SaslContext {
        $resolved = $this->resolveOptions(
            $options ?? new PlainOptions(),
            PlainOptions::class,
        );
        $message = $received === null ? null : $this->encoder->decode($received, $this->context);

        return $this->context->isServerMode()
            ? $this->serverProcess($message, $resolved)
            : $this->clientProcess($resolved);
    }

    /**
     * @throws SaslException
     */
    private function serverProcess(
        ?Message $message,
        PlainOptions $options,
    ): SaslContext {
        if ($message === null) {
            return $this->context;
        }
        if ($options->getValidate() === null) {
            throw new SaslException('You must pass a callable validate option to the plain mechanism in server mode.');
        }
        $rawAuthzId = $message->get(SaslContext::AUTHZID);
        $authzId = is_string($rawAuthzId) ? $rawAuthzId : null;
        $authcId = $message->getString('authcid');
        $password = $message->getString('password');

        $this->context->setIsComplete(true);
        $this->context->setIsAuthenticated(($options->getValidate())($authzId, $authcId, $password));
        $this->context->set(SaslContext::AUTHZID, $authzId);

        return $this->context;
    }

    /**
     * @throws SaslException
     */
    private function clientProcess(PlainOptions $options): SaslContext
    {
        if ($options->getUsername() === null) {
            throw new SaslException('You must supply a username for the PLAIN mechanism.');
        }
        if ($options->getPassword() === null) {
            throw new SaslException('You must supply a password for the PLAIN mechanism.');
        }
        // RFC 4616 2 omits the authzid unless the client is asking to act as a different identity.
        $message = new Message([
            SaslContext::AUTHZID => $options->getAuthzId(),
            'authcid' => $options->getUsername(),
            'password' => $options->getPassword(),
        ]);
        $this->context->setResponse($this->encoder->encode($message, $this->context));
        $this->context->setIsComplete(true);

        return $this->context;
    }
}
