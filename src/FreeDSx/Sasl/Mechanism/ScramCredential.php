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

namespace FreeDSx\Sasl\Mechanism;

use FreeDSx\Sasl\Exception\SaslException;
use FreeDSx\Sasl\SaslPrep;
use SensitiveParameter;

use function base64_decode;
use function base64_encode;
use function hash;
use function hash_equals;
use function hash_hmac;
use function hash_pbkdf2;
use function preg_match;
use function sprintf;
use function strlen;

/**
 * The authentication information a SCRAM server stores for an identity in place of its password (RFC 5802 section 2.2).
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class ScramCredential
{
    public const MAX_ITERATIONS = 1000000;

    private const HMAC_CLIENT_KEY = 'Client Key';

    private const HMAC_SERVER_KEY = 'Server Key';

    /**
     * The RFC 5803 / RFC 3112 value: scheme $ iterations:salt $ StoredKey:ServerKey, optionally spaced around each "$".
     */
    private const STORED_FORM_PATTERN = '/^ *(?<scheme>[A-Z0-9_.\/-]+)'
        . ' *\$ *(?<iterations>[0-9]{1,10}):(?<salt>[A-Za-z0-9+\/=]+)'
        . ' *\$ *(?<storedKey>[A-Za-z0-9+\/=]+):(?<serverKey>[A-Za-z0-9+\/=]+) *$/D';

    /**
     * @throws SaslException when the salt is empty, the iteration count is out of range, or a key has the wrong length.
     */
    public function __construct(
        private HashAlgorithm $algorithm,
        private string $salt,
        private int $iterations,
        #[SensitiveParameter]
        private string $storedKey,
        #[SensitiveParameter]
        private string $serverKey,
    ) {
        if ($salt === '') {
            throw new SaslException('The SCRAM salt must not be empty.');
        }
        self::checkedIterations($iterations);

        $keyLength = strlen(hash(
            $algorithm->value,
            '',
            true,
        ));

        if (strlen($storedKey) !== $keyLength || strlen($serverKey) !== $keyLength) {
            throw new SaslException('The SCRAM keys do not match the length of the hash algorithm.');
        }
    }

    /**
     * Derives the credential for a password, applying SASLprep to it first.
     *
     * @throws SaslException when SASLprep refuses the password or the salt or iteration count is invalid.
     */
    public static function derive(
        HashAlgorithm $algorithm,
        #[SensitiveParameter]
        string $password,
        string $salt,
        int $iterations,
    ): self {
        $saltedPassword = hash_pbkdf2(
            $algorithm->value,
            SaslPrep::prepare($password),
            $salt,
            self::checkedIterations($iterations),
            0,
            true,
        );
        $clientKey = self::hmac(
            $algorithm,
            $saltedPassword,
            self::HMAC_CLIENT_KEY,
        );

        return new self(
            $algorithm,
            $salt,
            $iterations,
            hash(
                $algorithm->value,
                $clientKey,
                true,
            ),
            self::hmac(
                $algorithm,
                $saltedPassword,
                self::HMAC_SERVER_KEY,
            ),
        );
    }

    /**
     * Reads the RFC 5803 authPassword form, e.g. "SCRAM-SHA-256$4096:<salt>$<StoredKey>:<ServerKey>".
     *
     * @throws SaslException when the value is malformed or names an unknown SCRAM hash.
     */
    public static function fromString(#[SensitiveParameter] string $value): self
    {
        if (preg_match(self::STORED_FORM_PATTERN, $value, $matches) !== 1) {
            throw new SaslException('The SCRAM credential is not in the RFC 5803 format.');
        }

        return new self(
            self::algorithmOf($matches['scheme']),
            self::decode($matches['salt']),
            (int) $matches['iterations'],
            self::decode($matches['storedKey']),
            self::decode($matches['serverKey']),
        );
    }

    /**
     * Writes the RFC 5803 authPassword form.
     */
    public function toString(): string
    {
        return sprintf(
            '%s$%d:%s$%s:%s',
            self::schemeOf($this->algorithm)->value,
            $this->iterations,
            base64_encode($this->salt),
            base64_encode($this->storedKey),
            base64_encode($this->serverKey),
        );
    }

    public function getAlgorithm(): HashAlgorithm
    {
        return $this->algorithm;
    }

    public function getSalt(): string
    {
        return $this->salt;
    }

    public function getIterations(): int
    {
        return $this->iterations;
    }

    public function getStoredKey(): string
    {
        return $this->storedKey;
    }

    public function getServerKey(): string
    {
        return $this->serverKey;
    }

    /**
     * Whether the password is the one behind this credential, where a password SASLprep refuses never is.
     */
    public function isPassword(#[SensitiveParameter] string $password): bool
    {
        try {
            $derived = self::derive(
                $this->algorithm,
                $password,
                $this->salt,
                $this->iterations,
            );
        } catch (SaslException) {
            return false;
        }

        return hash_equals(
            $this->storedKey,
            $derived->storedKey,
        );
    }

    /**
     * Whether the client proof was made from the password behind this credential (RFC 5802 section 3).
     */
    public function isValidProof(
        string $clientProof,
        string $authMessage,
    ): bool {
        if (strlen($clientProof) !== strlen($this->storedKey)) {
            return false;
        }

        $clientSignature = self::hmac(
            $this->algorithm,
            $this->storedKey,
            $authMessage,
        );

        return hash_equals(
            $this->storedKey,
            hash(
                $this->algorithm->value,
                $clientProof ^ $clientSignature,
                true,
            ),
        );
    }

    /**
     * The signature proving to the client that the server holds this credential.
     */
    public function serverSignature(string $authMessage): string
    {
        return self::hmac(
            $this->algorithm,
            $this->serverKey,
            $authMessage,
        );
    }

    /**
     * The iteration count, once it is within the range SCRAM allows.
     *
     * @return int<1, self::MAX_ITERATIONS>
     * @throws SaslException
     */
    public static function checkedIterations(int $iterations): int
    {
        if ($iterations >= 1 && $iterations <= self::MAX_ITERATIONS) {
            return $iterations;
        }

        throw new SaslException(sprintf(
            'The SCRAM iteration count must be between 1 and %d.',
            self::MAX_ITERATIONS,
        ));
    }

    /**
     * @throws SaslException
     */
    private static function algorithmOf(string $scheme): HashAlgorithm
    {
        $mechanism = MechanismName::tryFrom($scheme);

        if ($mechanism === null || $mechanism->isChannelBinding()) {
            throw new SaslException('The SCRAM credential names an unknown SCRAM hash.');
        }

        return $mechanism->hashAlgorithm()
            ?? throw new SaslException('The SCRAM credential names an unknown SCRAM hash.');
    }

    private static function schemeOf(HashAlgorithm $algorithm): MechanismName
    {
        return match ($algorithm) {
            HashAlgorithm::SHA1 => MechanismName::SCRAM_SHA1,
            HashAlgorithm::SHA224 => MechanismName::SCRAM_SHA224,
            HashAlgorithm::SHA256 => MechanismName::SCRAM_SHA256,
            HashAlgorithm::SHA384 => MechanismName::SCRAM_SHA384,
            HashAlgorithm::SHA512 => MechanismName::SCRAM_SHA512,
            HashAlgorithm::SHA3_512 => MechanismName::SCRAM_SHA3_512,
        };
    }

    /**
     * @throws SaslException
     */
    private static function decode(#[SensitiveParameter] string $value): string
    {
        $decoded = base64_decode(
            $value,
            true,
        );

        if ($decoded === false) {
            throw new SaslException('The SCRAM credential holds a value that is not valid base64.');
        }

        return $decoded;
    }

    private static function hmac(
        HashAlgorithm $algorithm,
        string $key,
        string $data,
    ): string {
        return hash_hmac(
            $algorithm->value,
            $data,
            $key,
            true,
        );
    }
}
