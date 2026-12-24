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

use FreeDSx\Sasl\Encoder\ScramEncoder;
use FreeDSx\Sasl\Exception\SaslException;
use FreeDSx\Sasl\Factory\NonceTrait;
use FreeDSx\Sasl\Mechanism\HashAlgorithm;
use FreeDSx\Sasl\Mechanism\ScramCredential;
use FreeDSx\Sasl\Message;
use FreeDSx\Sasl\Options\ChallengeOptionsInterface;
use FreeDSx\Sasl\Options\ScramOptions;
use FreeDSx\Sasl\SaslContext;
use FreeDSx\Sasl\SaslPrep;
use SensitiveParameter;

/**
 * The SCRAM challenge / response class (RFC 5802).
 *
 * Handles all SCRAM hash variants and both standard and channel-binding (-PLUS) variants.
 *
 * Client flow (client-first):
 *   1. challenge(null, options)          -> client-first-message
 *   2. challenge(server-first, options)  -> client-final-message (with proof)
 *   3. challenge(server-final, options)  -> null (verifies server signature, sets isAuthenticated)
 *
 * Server flow:
 *   1. challenge(null, options)          -> null (SCRAM is client-initiated)
 *   2. challenge(client-first, options)  -> server-first-message
 *   3. challenge(client-final, options)  -> server-final-message (v= or e=)
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class ScramChallenge implements ChallengeInterface
{
    use NonceTrait;
    use ResolvesOptionsTrait;

    /**
     * Default nonce size in bytes. Produces ~32 base64 characters; well above the RFC 5802 minimum.
     */
    private const NONCE_SIZE = 24;

    /**
     * Minimum PBKDF2 iteration count the client will accept from a server, keyed by HashAlgorithm value.
     * Values follow RFC 5802 (SHA-1: 4096) and RFC 7677 (SHA-256: 4096).
     */
    private const MIN_ITERATIONS = [
        'sha1' => 4096,
        'sha224' => 4096,
        'sha256' => 4096,
        'sha384' => 4096,
        'sha512' => 4096,
        'sha3-512' => 4096,
    ];

    /**
     * Default PBKDF2 iteration count used when the server generates a challenge, keyed by
     * HashAlgorithm value. Based on RFC 7677 §4 guidance (≥15,000 for SHA-256), scaled conservatively
     * for stronger hash variants.
     */
    private const DEFAULT_ITERATIONS = [
        'sha1' => 10000,
        'sha224' => 15000,
        'sha256' => 15000,
        'sha384' => 10000,
        'sha512' => 10000,
        'sha3-512' => 10000,
    ];

    private const HMAC_CLIENT_KEY = 'Client Key';

    private const HMAC_SERVER_KEY = 'Server Key';

    /**
     * The GS2 channel binding flag of a client binding the channel, followed by "=" and the binding type.
     */
    private const CBIND_FLAG_BINDS = 'p';

    /**
     * The GS2 channel binding flag of a client that does not support channel binding.
     */
    private const CBIND_FLAG_UNSUPPORTED = 'n';

    /**
     * The GS2 channel binding flag of a client that supports channel binding but thinks the server does not.
     */
    private const CBIND_FLAG_SERVER_UNSUPPORTED = 'y';

    /**
     * Context keys used to thread state between challenge invocations.
     */
    private const CTX_GS2_HEADER = 'scram-gs2-header';

    private const CTX_CNONCE = 'scram-cnonce';

    private const CTX_CLIENT_FIRST_BARE = 'scram-client-first-bare';

    private const CTX_SERVER_SIGNATURE = 'scram-server-signature';

    private const CTX_NONCE = 'scram-nonce';

    private const CTX_SALT = 'scram-salt';

    private const CTX_ITERATIONS = 'scram-iterations';

    private const CTX_SERVER_FIRST = 'scram-server-first';

    private const INVALID_PROOF = 'e=invalid-proof';

    private const BINDINGS_DONT_MATCH = 'e=channel-bindings-dont-match';

    private const SERVER_DOES_SUPPORT_BINDING = 'e=server-does-support-channel-binding';

    private const BINDING_NOT_SUPPORTED = 'e=channel-binding-not-supported';

    private const UNSUPPORTED_BINDING_TYPE = 'e=unsupported-channel-binding-type';

    private readonly SaslContext $context;

    private readonly ScramEncoder $encoder;

    public function __construct(
        bool $isServerMode = false,
        private readonly HashAlgorithm $hashAlgorithm = HashAlgorithm::SHA256,
        private readonly bool $isChannelBinding = false,
    ) {
        $this->encoder = new ScramEncoder();
        $this->context = new SaslContext();
        $this->context->setIsServerMode($isServerMode);
    }

    public function challenge(
        ?string $received = null,
        ?ChallengeOptionsInterface $options = null,
    ): SaslContext {
        $resolved = $this->resolveOptions(
            $options ?? new ScramOptions(),
            ScramOptions::class,
        );

        # Keep the raw received string for auth-message construction before decoding.
        $rawReceived = $received;
        $message = $received !== null ? $this->encoder->decode($received, $this->context) : null;

        $response = $this->context->isServerMode()
            ? $this->generateServerResponse($message, $rawReceived, $resolved)
            : $this->generateClientResponse($message, $rawReceived, $resolved);

        $this->context->setResponse($response);

        return $this->context;
    }

    /**
     * @throws SaslException
     */
    private function generateClientResponse(
        ?Message $received,
        ?string $rawReceived,
        ScramOptions $options,
    ): ?string {
        if ($options->getCredential() !== null) {
            throw new SaslException('A stored SCRAM credential can only be used by a server.');
        }

        # Step 1: No message yet — generate client-first-message.
        if ($received === null) {
            return $this->generateClientFirst($options);
        }

        # Step 2: Server-first-message received (contains 's' and 'i') — generate client-final-message.
        if ($this->isExpectedServerFirst($received)) {
            return $this->generateClientFinal($received, (string) $rawReceived, $options);
        }

        # Step 3: Server-final-message received (contains 'v' or 'e') — verify and complete.
        if ($this->isExpectedServerFinal($received)) {
            $this->verifyServerFinal($received);

            return null;
        }

        throw new SaslException('Unexpected SCRAM message received on the client.');
    }

    private function isExpectedServerFirst(Message $received): bool
    {
        return !$this->context->has(self::CTX_SERVER_SIGNATURE)
            && $received->has('s')
            && $received->has('i');
    }

    /**
     * Whether this is a server error, or a signature arriving once there is a client proof for it to answer.
     */
    private function isExpectedServerFinal(Message $received): bool
    {
        if ($this->context->isComplete()) {
            return false;
        }

        return $received->has('e')
            || ($received->has('v') && $this->context->has(self::CTX_SERVER_SIGNATURE));
    }

    /**
     * @throws SaslException
     */
    private function generateServerResponse(
        ?Message $received,
        ?string $rawReceived,
        ScramOptions $options,
    ): ?string {
        # SCRAM is client-initiated — the server has no opening message.
        if ($received === null) {
            return null;
        }

        # Step 1: Client-first-message received (contains 'n' and 'r', no proof yet).
        if ($this->isExpectedClientFirst($received)) {
            return $this->generateServerFirst($received, (string) $rawReceived, $options);
        }

        # Step 2: Client-final-message received (contains channel binding 'c' and proof 'p').
        if ($this->isExpectedClientFinal($received)) {
            return $this->generateServerFinal(
                $received,
                (string) $rawReceived,
                $options,
            );
        }

        throw new SaslException('Unexpected SCRAM message received on the server.');
    }

    private function isExpectedClientFirst(Message $received): bool
    {
        return !$this->context->has(self::CTX_SERVER_FIRST)
            && $received->has('n')
            && $received->has('r')
            && !$received->has('p');
    }

    private function isExpectedClientFinal(Message $received): bool
    {
        return $this->context->has(self::CTX_SERVER_FIRST)
            && !$this->context->isComplete()
            && $received->has('c')
            && $received->has('p');
    }

    /**
     * @throws SaslException
     */
    private function generateClientFirst(ScramOptions $options): string
    {
        $username = $options->getUsername();
        if ($username === null) {
            throw new SaslException('A username is required to initiate SCRAM authentication.');
        }

        $cnonce = $options->getCnonce() ?? $this->generateNonce(self::NONCE_SIZE);
        if ($cnonce === '') {
            throw new SaslException('The client nonce must not be empty.');
        }

        $gs2Header = $this->clientBindingFlag($options) . ',,';

        # RFC 5802 §5.1: apply SASLprep before encoding the username, and abort when nothing is left of it.
        $username = SaslPrep::prepare($username);
        if ($username === '') {
            throw new SaslException('The SCRAM username must not be empty.');
        }

        # RFC 5802 section 5.1: '=' and ',' in the username must be encoded.
        $username = str_replace(['=', ','], ['=3D', '=2C'], $username);

        $clientFirstBare = 'n=' . $username . ',r=' . $cnonce;

        $this->context->set(self::CTX_GS2_HEADER, $gs2Header);
        $this->context->set(self::CTX_CNONCE, $cnonce);
        $this->context->set(self::CTX_CLIENT_FIRST_BARE, $clientFirstBare);

        return $gs2Header . $clientFirstBare;
    }

    /**
     * The GS2 flag telling the server whether the channel is bound, could have been, or cannot be (RFC 5802 §6).
     *
     * @throws SaslException
     */
    private function clientBindingFlag(ScramOptions $options): string
    {
        $cbindType = $options->getCbindType();

        if (!$this->isChannelBinding) {
            return $cbindType === null && $options->getCbindData() === null
                ? self::CBIND_FLAG_UNSUPPORTED
                : self::CBIND_FLAG_SERVER_UNSUPPORTED;
        }
        if ($cbindType === null) {
            throw new SaslException('A channel binding type is required to bind the channel.');
        }
        $this->validateCbindType($cbindType);

        return self::CBIND_FLAG_BINDS . '=' . $cbindType;
    }

    /**
     * The channel data covered by the client proof, which only a mechanism that binds the channel carries.
     *
     * @throws SaslException
     */
    private function clientBindingData(ScramOptions $options): string
    {
        if (!$this->isChannelBinding) {
            return '';
        }

        $cbindData = $options->getCbindData() ?? '';
        if ($cbindData === '') {
            throw new SaslException('Channel binding data is required to bind the channel.');
        }

        return $cbindData;
    }

    /**
     * @throws SaslException
     */
    private function generateClientFinal(
        Message $serverFirst,
        string $rawServerFirst,
        ScramOptions $options,
    ): string {
        $password = $options->getPassword();
        if ($password === null) {
            throw new SaslException('A password is required to complete SCRAM authentication.');
        }

        # Guard against out-of-order calls: client-first must have run first to populate the cnonce.
        $cnonce = $this->context->getStringOrFail(
            self::CTX_CNONCE,
            'client-final called before client-first: no client nonce found in context.',
        );

        # The full nonce must begin with the client nonce we sent — verify before processing anything else.
        [$fullNonce, $salt, $iterations] = $this->parseServerFirst($serverFirst, $cnonce);

        # Channel binding value: base64(gs2-header + cbind-data).
        $gs2Header = $this->context->getString(self::CTX_GS2_HEADER);
        $channelBinding = base64_encode($gs2Header . $this->clientBindingData($options));

        $clientFinalWithoutProof = 'c=' . $channelBinding . ',r=' . $fullNonce;

        # RFC 5802 §3: AuthMessage = client-first-bare "," server-first "," client-final-without-proof
        $authMessage = $this->context->getString(self::CTX_CLIENT_FIRST_BARE)
            . ',' . $rawServerFirst
            . ',' . $clientFinalWithoutProof;

        $saltedPassword = $this->deriveSaltedPassword($password, $salt, $iterations);
        $clientProof = $this->makeClientProof($saltedPassword, $authMessage);

        # Pre-compute the expected server signature so we can verify it in step 3.
        $serverKey = $this->hmac($saltedPassword, self::HMAC_SERVER_KEY);
        $serverSignature = $this->hmac($serverKey, $authMessage);
        $this->context->set(
            self::CTX_SERVER_SIGNATURE,
            base64_encode($serverSignature),
        );

        return $clientFinalWithoutProof . ',p=' . base64_encode($clientProof);
    }

    /**
     * @throws SaslException
     */
    private function verifyServerFinal(Message $serverFinal): void
    {
        $this->context->setIsComplete(true);

        if ($serverFinal->has('e')) {
            throw new SaslException(sprintf(
                'SCRAM authentication failed with server error: %s',
                $serverFinal->getString('e'),
            ));
        }

        $expectedSig = $this->context->getString(self::CTX_SERVER_SIGNATURE);
        $receivedSig = $serverFinal->getString('v');

        if (!hash_equals($expectedSig, $receivedSig)) {
            throw new SaslException('The server signature does not match the expected value.');
        }

        $this->context->setIsAuthenticated(true);
    }

    /**
     * @throws SaslException
     */
    private function generateServerFirst(
        Message $clientFirst,
        string $rawClientFirst,
        ScramOptions $options,
    ): string {
        $cnonce = $clientFirst->getString('r');
        $snonce = $options->getNonce() ?? $this->generateNonce(self::NONCE_SIZE);
        $fullNonce = $cnonce . $snonce;

        $credential = $this->storedCredential($options);
        $salt = $credential?->getSalt() ?? $options->getSalt() ?? random_bytes(16);
        $iterations = ScramCredential::checkedIterations(
            $credential?->getIterations()
            ?? $options->getIterations()
            ?? self::DEFAULT_ITERATIONS[$this->hashAlgorithm->value],
        );
        if ($salt === '') {
            throw new SaslException('The SCRAM salt must not be empty.');
        }

        $gs2Header = $clientFirst->getStringOrFail(
            ScramEncoder::GS2_HEADER,
            'Unable to parse GS2 header from client-first-message.',
        );
        $clientFirstBare = substr(
            $rawClientFirst,
            strlen($gs2Header),
        );
        $serverFirst = 'r=' . $fullNonce . ',s=' . base64_encode($salt) . ',i=' . $iterations;

        $this->context->set(
            self::CTX_GS2_HEADER,
            $gs2Header,
        );
        $this->context->set(self::CTX_CLIENT_FIRST_BARE, $clientFirstBare);
        $this->context->set(self::CTX_NONCE, $fullNonce);
        $this->context->set(self::CTX_SALT, $salt);
        $this->context->set(self::CTX_ITERATIONS, $iterations);
        $this->context->set(self::CTX_SERVER_FIRST, $serverFirst);
        if ($clientFirst->has(SaslContext::AUTHZID)) {
            $this->context->set(
                SaslContext::AUTHZID,
                $clientFirst->getString(SaslContext::AUTHZID),
            );
        }

        return $serverFirst;
    }

    /**
     * Returns 'v=<server-signature>' on success, or 'e=<error>' on failure.
     *
     * @throws SaslException
     */
    private function generateServerFinal(
        Message $clientFinal,
        string $rawClientFinal,
        ScramOptions $options,
    ): string {
        $this->context->setIsComplete(true);
        $clientFinalWithoutProof = $this->withoutProof(
            $rawClientFinal,
            $clientFinal->getString('p'),
        );

        $fullNonce = $this->context->getString(self::CTX_NONCE);
        $clientNonce = $clientFinal->getString('r');
        if ($clientNonce !== $fullNonce) {
            return self::INVALID_PROOF;
        }

        # The binding is judged before any per-user state, which keeps it from telling unknown users apart.
        $bindingError = $this->channelBindingError(
            $clientFinal,
            $options,
        );
        if ($bindingError !== null) {
            return $bindingError;
        }

        $credential = $this->verifyingCredential($options);

        if ($credential === null) {
            return self::INVALID_PROOF;
        }

        $authMessage = $this->context->getString(self::CTX_CLIENT_FIRST_BARE)
            . ',' . $this->context->getString(self::CTX_SERVER_FIRST)
            . ',' . $clientFinalWithoutProof;
        $clientProof = base64_decode(
            $clientFinal->getString('p'),
            true,
        );

        if ($clientProof === false || !$credential->isValidProof($clientProof, $authMessage)) {
            return self::INVALID_PROOF;
        }

        $this->context->setIsAuthenticated(true);

        return 'v=' . base64_encode($credential->serverSignature($authMessage));
    }

    /**
     * The client-final-message as received up to its proof, so any extensions stay covered by the proof.
     *
     * @throws SaslException
     */
    private function withoutProof(
        string $rawClientFinal,
        string $proof,
    ): string {
        $proofAttr = ',p=' . $proof;

        if (!str_ends_with($rawClientFinal, $proofAttr)) {
            throw new SaslException('The proof must be the last attribute of the client-final-message.');
        }

        return substr(
            $rawClientFinal,
            0,
            -strlen($proofAttr),
        );
    }

    /**
     * The stored credential the server was given, refused when combined with the values it replaces.
     *
     * @throws SaslException
     */
    private function storedCredential(ScramOptions $options): ?ScramCredential
    {
        $credential = $options->getCredential();

        if ($credential === null) {
            return null;
        }
        if ($this->setsCredentialInputs($options)) {
            throw new SaslException('A stored SCRAM credential replaces the password, salt and iteration count.');
        }
        if ($credential->getAlgorithm() !== $this->hashAlgorithm) {
            throw new SaslException('The stored SCRAM credential does not use the hash algorithm of the mechanism.');
        }

        return $credential;
    }

    /**
     * Whether the options set any value a stored credential replaces.
     */
    private function setsCredentialInputs(ScramOptions $options): bool
    {
        return $options->getPassword() !== null
            || $options->getSalt() !== null
            || $options->getIterations() !== null;
    }

    /**
     * The credential the client proof is checked against: the stored one, or one derived from the password.
     *
     * @throws SaslException when the stored credential is not the one the server-first message was built from.
     */
    private function verifyingCredential(ScramOptions $options): ?ScramCredential
    {
        $salt = $this->context->getString(self::CTX_SALT);
        $iterations = $this->context->getInt(self::CTX_ITERATIONS) ?? 1;
        $credential = $this->storedCredential($options);

        if ($credential !== null) {
            return $this->sentCredential(
                $credential,
                $salt,
                $iterations,
            );
        }

        $password = $options->getPassword();

        if ($password === null) {
            return null;
        }

        try {
            return ScramCredential::derive(
                $this->hashAlgorithm,
                $password,
                $salt,
                $iterations,
            );
        } catch (SaslException) {
            return null;
        }
    }

    /**
     * @throws SaslException when the credential is not the one the server-first message was built from.
     */
    private function sentCredential(
        ScramCredential $credential,
        string $salt,
        int $iterations,
    ): ScramCredential {
        if ($credential->getSalt() === $salt && $credential->getIterations() === $iterations) {
            return $credential;
        }

        throw new SaslException('The stored SCRAM credential does not match the salt and iterations sent.');
    }

    /**
     * RFC 5802 section 6: the error to answer when the client's channel binding flag or c= value is refused, else null.
     */
    private function channelBindingError(
        Message $clientFinal,
        ScramOptions $options,
    ): ?string {
        $gs2Header = $this->context->getString(self::CTX_GS2_HEADER);
        $flag = $gs2Header[0] ?? '';

        if ($flag === self::CBIND_FLAG_BINDS) {
            return $this->boundChannelError(
                $gs2Header,
                $clientFinal,
                $options,
            );
        }
        if ($flag === self::CBIND_FLAG_SERVER_UNSUPPORTED && $options->getCbindData() !== null) {
            return self::SERVER_DOES_SUPPORT_BINDING;
        }
        # A -PLUS mechanism exists only to bind the channel, which a client sending "n" or "y" declines.
        if ($this->isChannelBinding) {
            return self::BINDINGS_DONT_MATCH;
        }

        return $this->isBindingEchoed(
            $clientFinal,
            $gs2Header,
        ) ? null : self::BINDINGS_DONT_MATCH;
    }

    /**
     * The error for a client asking to bind the channel, else null once its c= value carries this channel's data.
     */
    private function boundChannelError(
        string $gs2Header,
        Message $clientFinal,
        ScramOptions $options,
    ): ?string {
        $cbindData = $options->getCbindData() ?? '';

        if (!$this->isChannelBinding || $cbindData === '') {
            return self::BINDING_NOT_SUPPORTED;
        }

        $requestedType = substr(
            explode(
                ',',
                $gs2Header,
                2,
            )[0],
            2,
        );

        if ($requestedType !== $this->serverBindingType($options)) {
            return self::UNSUPPORTED_BINDING_TYPE;
        }

        return $this->isBindingEchoed(
            $clientFinal,
            $gs2Header . $cbindData,
        ) ? null : self::BINDINGS_DONT_MATCH;
    }

    /**
     * The binding type the server's data belongs to, which data supplied without a type leaves unknown.
     *
     * @throws SaslException
     */
    private function serverBindingType(ScramOptions $options): string
    {
        return $options->getCbindType()
            ?? throw new SaslException('Channel binding data was supplied without its channel binding type.');
    }

    /**
     * Whether the client's c= value is the base64 channel binding input this server expects.
     */
    private function isBindingEchoed(
        Message $clientFinal,
        string $cbindInput,
    ): bool {
        return hash_equals(
            base64_encode($cbindInput),
            $clientFinal->getString('c'),
        );
    }

    /**
     * Validates and parses the server-first-message fields needed by the client.
     *
     * @return array{0: string, 1: string, 2: int} full nonce, salt, iterations
     *
     * @throws SaslException
     */
    private function parseServerFirst(
        Message $serverFirst,
        string $cnonce,
    ): array {
        $fullNonce = $serverFirst->getString('r');
        if (strncmp($fullNonce, $cnonce, strlen($cnonce)) !== 0) {
            throw new SaslException('The server nonce does not begin with the client nonce.');
        }

        $salt = base64_decode(
            $serverFirst->getString('s'),
            true,
        );
        if ($salt === false) {
            throw new SaslException('The server-provided salt is not valid base64.');
        }

        $iterations = $serverFirst->getIntOrParse('i') ?? 0;
        $minIterations = self::MIN_ITERATIONS[$this->hashAlgorithm->value];
        if ($iterations < $minIterations) {
            throw new SaslException(sprintf(
                'The server iteration count of %d is below the minimum of %d for %s.',
                $iterations,
                $minIterations,
                $this->hashAlgorithm->value,
            ));
        }
        if ($iterations > ScramCredential::MAX_ITERATIONS) {
            throw new SaslException(sprintf(
                'The server iteration count of %d exceeds the maximum allowed of %d.',
                $iterations,
                ScramCredential::MAX_ITERATIONS,
            ));
        }

        return [
            $fullNonce,
            $salt,
            $iterations
        ];
    }

    /**
     * Applies SASLprep to the password and derives the SCRAM SaltedPassword via PBKDF2.
     *
     * @throws SaslException if SASLprep rejects the password.
     */
    private function deriveSaltedPassword(
        #[SensitiveParameter]
        string $password,
        string $salt,
        int $iterations,
    ): string {
        return $this->pbkdf2(
            SaslPrep::prepare($password),
            $salt,
            $iterations,
        );
    }

    /**
     * Computes the SCRAM SaltedPassword using PBKDF2.
     *
     *   SaltedPassword := Hi(Normalize(password), salt, i)
     */
    private function pbkdf2(
        #[SensitiveParameter]
        string $password,
        string $salt,
        int $iterations,
    ): string {
        return hash_pbkdf2(
            $this->hashAlgorithm->value,
            $password,
            $salt,
            max(1, $iterations),
            0,
            true,
        );
    }

    /**
     * Computes an HMAC with the configured hash algorithm, returning raw bytes.
     */
    private function hmac(
        #[SensitiveParameter]
        string $key,
        string $data,
    ): string {
        return hash_hmac(
            $this->hashAlgorithm->value,
            $data,
            $key,
            true,
        );
    }

    /**
     * Computes a hash with the configured hash algorithm, returning raw bytes.
     */
    private function hash(#[SensitiveParameter] string $data): string
    {
        return hash(
            $this->hashAlgorithm->value,
            $data,
            true,
        );
    }

    private function makeClientProof(
        #[SensitiveParameter]
        string $saltedPassword,
        string $authMessage,
    ): string {
        $clientKey = $this->hmac(
            $saltedPassword,
            self::HMAC_CLIENT_KEY
        );
        $storedKey = $this->hash($clientKey);
        $clientSignature = $this->hmac(
            $storedKey,
            $authMessage
        );

        return $clientKey ^ $clientSignature;
    }

    /**
     * RFC 5801 §4: cb-type = 1*(ALPHA / DIGIT / "." / "-"). Reject anything else to prevent
     * GS2 header injection (e.g. a type containing ',,' would corrupt the auth-message).
     *
     * @throws SaslException
     */
    private function validateCbindType(string $cbindType): void
    {
        if (preg_match('/^[A-Za-z0-9.\-]+$/', $cbindType) !== 1) {
            throw new SaslException(
                'The channel binding type contains invalid characters. ' .
                'Only alphanumeric characters, hyphens, and dots are permitted.',
            );
        }
    }
}
