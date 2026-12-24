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
use FreeDSx\Sasl\Mechanism\MechanismInterface;
use FreeDSx\Sasl\Mechanism\MechanismName;
use FreeDSx\Sasl\Options\SelectOptions;

/**
 * Given an array of mechanism names, choose the best one available.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class MechanismSelector
{
    /**
     * The mechanisms from most to least preferred, an order RFC 4422 leaves to the client.
     */
    private const PREFERENCE = [
        MechanismName::EXTERNAL,
        // A server that can bind the channel refuses a capable client that does not, so these outrank any hash.
        MechanismName::SCRAM_SHA3_512_PLUS,
        MechanismName::SCRAM_SHA512_PLUS,
        MechanismName::SCRAM_SHA384_PLUS,
        MechanismName::SCRAM_SHA256_PLUS,
        MechanismName::SCRAM_SHA224_PLUS,
        MechanismName::SCRAM_SHA1_PLUS,
        MechanismName::SCRAM_SHA3_512,
        MechanismName::SCRAM_SHA512,
        MechanismName::SCRAM_SHA384,
        MechanismName::SCRAM_SHA256,
        MechanismName::SCRAM_SHA224,
        MechanismName::SCRAM_SHA1,
        MechanismName::DIGEST_MD5,
        MechanismName::CRAM_MD5,
        MechanismName::PLAIN,
        MechanismName::ANONYMOUS,
    ];

    /**
     * The mechanisms that send the password as is, or that do not authenticate at all.
     */
    private const UNPROTECTED = [
        MechanismName::PLAIN,
        MechanismName::ANONYMOUS,
    ];

    /**
     * @param MechanismInterface[] $mechanisms
     */
    public function __construct(private readonly array $mechanisms)
    {
    }

    /**
     * @param MechanismName[] $choices
     *
     * @throws SaslException
     */
    public function select(
        array $choices = [],
        ?SelectOptions $options = null,
    ): MechanismInterface {
        $options ??= new SelectOptions();
        $offered = $this->filterFromChoices($choices);
        $usable = array_filter(
            $offered,
            fn (MechanismInterface $mech): bool => $this->isUsable(
                $mech,
                $options,
            ),
        );
        $selected = $this->mostPreferred($usable) ?? $this->throwNoneFound($choices);

        if ($this->isWeakFallback($selected, $offered, $options)) {
            throw new SaslException(sprintf(
                'Refusing to fall back to %s, as SCRAM is offered with channel binding. '
                . 'Select with channel binding enabled, or get the mechanism by name.',
                $selected->getName()->value,
            ));
        }

        return $selected;
    }

    /**
     * @param MechanismInterface[] $mechanisms
     */
    private function mostPreferred(array $mechanisms): ?MechanismInterface
    {
        foreach (self::PREFERENCE as $name) {
            foreach ($mechanisms as $mech) {
                if ($mech->getName() === $name) {
                    return $mech;
                }
            }
        }

        return null;
    }

    /**
     * Whether SCRAM was only left out for lack of channel binding, leaving a mechanism that does not protect the login.
     *
     * @param MechanismInterface[] $offered
     */
    private function isWeakFallback(
        MechanismInterface $selected,
        array $offered,
        SelectOptions $options,
    ): bool {
        if ($options->isUseChannelBinding() || !in_array($selected->getName(), self::UNPROTECTED, true)) {
            return false;
        }

        foreach ($offered as $mech) {
            if ($mech->getName()->isChannelBinding()) {
                return true;
            }
        }

        return false;
    }

    /**
     * @param MechanismName[] $choices
     *
     * @return MechanismInterface[]
     */
    private function filterFromChoices(array $choices): array
    {
        if (count($choices) === 0) {
            return $this->mechanisms;
        }

        return array_filter(
            $this->mechanisms,
            static fn (MechanismInterface $mech): bool => in_array(
                $mech->getName(),
                $choices,
                true,
            ),
        );
    }

    private function isUsable(
        MechanismInterface $mech,
        SelectOptions $options,
    ): bool {
        if ($mech->getName()->isChannelBinding() && !$options->isUseChannelBinding()) {
            return false;
        }
        if ($mech->getName() === MechanismName::EXTERNAL && !$options->isUseExternal()) {
            return false;
        }

        return $this->hasSecurityLayer(
            $mech,
            $options,
        );
    }

    /**
     * Whether the mechanism offers one of the security layers asked for, if any were.
     */
    private function hasSecurityLayer(
        MechanismInterface $mech,
        SelectOptions $options,
    ): bool {
        if (!$options->isUseIntegrity() && !$options->isUsePrivacy()) {
            return true;
        }
        $strength = $mech->securityStrength();

        return ($options->isUseIntegrity() && $strength->supportsIntegrity())
            || ($options->isUsePrivacy() && $strength->supportsPrivacy());
    }

    /**
     * @param MechanismName[] $choices
     *
     * @throws SaslException
     */
    private function throwNoneFound(array $choices): never
    {
        $names = array_map(
            static fn (MechanismName $name): string => $name->value,
            $choices,
        );

        throw new SaslException(sprintf(
            'No supported SASL mechanisms could be found from the provided choices: %s',
            implode(', ', $names),
        ));
    }
}
