<?php

declare(strict_types=1);

namespace Keystead\Identity\Passkey;

use Doctrine\DBAL\Exception\UniqueConstraintViolationException;
use Doctrine\ORM\EntityManagerInterface;
use Keystead\Identity\Account\TenantUser;
use Psr\Clock\ClockInterface;
use Symfony\Component\DependencyInjection\Attribute\Autowire;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\Serializer\Encoder\JsonEncode;
use Symfony\Component\Serializer\Normalizer\AbstractObjectNormalizer;
use Symfony\Component\Serializer\SerializerInterface;
use Symfony\Component\Uid\Uuid;
use Webauthn\AttestationStatement\AttestationStatementSupportManager;
use Webauthn\AttestationStatement\NoneAttestationStatementSupport;
use Webauthn\AuthenticatorAssertionResponse;
use Webauthn\AuthenticatorAssertionResponseValidator;
use Webauthn\AuthenticatorAttestationResponse;
use Webauthn\AuthenticatorAttestationResponseValidator;
use Webauthn\AuthenticatorSelectionCriteria;
use Webauthn\CeremonyStep\CeremonyStepManagerFactory;
use Webauthn\CredentialRecord;
use Webauthn\Denormalizer\WebauthnSerializerFactory;
use Webauthn\PublicKeyCredential;
use Webauthn\PublicKeyCredentialCreationOptions;
use Webauthn\PublicKeyCredentialDescriptor;
use Webauthn\PublicKeyCredentialParameters;
use Webauthn\PublicKeyCredentialRequestOptions;
use Webauthn\PublicKeyCredentialRpEntity;
use Webauthn\PublicKeyCredentialUserEntity;
use Webauthn\SimpleFakeCredentialGenerator;
use Webauthn\TrustPath\EmptyTrustPath;

/**
 * Passkeys (WebAuthn) as second factor of tenant users (ADR 0035), with
 * web-auth/webauthn-lib: creation and request options, and the
 * verification of the browser's answers. No attestation is asked for; user
 * verification is preferred, not required, because the password is the
 * first factor.
 *
 * The relying party id is the host of the configured public address
 * (DEFAULT_URI), the request's host only while that is still the default
 * http://localhost or an IP address. HTTPS is required except for the hosts listed in
 * KEYSTEAD_WEBAUTHN_INSECURE_HOSTS (tests on localhost).
 */
final readonly class Passkeys
{
    public const int TIMEOUT_MS = 60000;

    /** ES256, EdDSA, RS256: what authenticators offer in practice. */
    private const array ALGORITHMS = [-7, -8, -257];

    public function __construct(
        private EntityManagerInterface $entityManager,
        private ClockInterface $clock,
        #[Autowire('%env(DEFAULT_URI)%')]
        private string $baseUri,
        #[Autowire('%kernel.secret%')]
        private string $secret,
        #[Autowire('%env(KEYSTEAD_WEBAUTHN_INSECURE_HOSTS)%')]
        private string $insecureHosts = '',
    ) {
    }

    public function relyingPartyId(Request $request): string
    {
        $host = parse_url($this->baseUri, \PHP_URL_HOST);

        // An IP address is no valid relying party id; nor is the default.
        $configured = \is_string($host) && '' !== $host && 'localhost' !== $host && false === filter_var(trim($host, '[]'), \FILTER_VALIDATE_IP);

        return $configured ? strtolower($host) : strtolower($request->getHost());
    }

    /**
     * @return list<PasskeyCredential>
     */
    public function of(TenantUser $user): array
    {
        return $this->entityManager->getRepository(PasskeyCredential::class)->findBy(['user' => $user], ['createdAt' => 'ASC']);
    }

    /**
     * Options for navigator.credentials.create(), as JSON; keep them in the
     * session until the answer comes back.
     */
    public function creationOptions(TenantUser $user, string $label, Request $request): string
    {
        $options = PublicKeyCredentialCreationOptions::create(
            PublicKeyCredentialRpEntity::create('Keystead', $this->relyingPartyId($request)),
            PublicKeyCredentialUserEntity::create($label, self::userHandle($user), $label),
            random_bytes(32),
            array_map(static fn (int $alg): PublicKeyCredentialParameters => PublicKeyCredentialParameters::createPk($alg), self::ALGORITHMS),
            AuthenticatorSelectionCriteria::create(null, AuthenticatorSelectionCriteria::USER_VERIFICATION_REQUIREMENT_PREFERRED, AuthenticatorSelectionCriteria::RESIDENT_KEY_REQUIREMENT_PREFERRED),
            PublicKeyCredentialCreationOptions::ATTESTATION_CONVEYANCE_PREFERENCE_NONE,
            array_map(self::descriptor(...), $this->of($user)),
            self::TIMEOUT_MS,
        );

        return $this->serialize($options);
    }

    /**
     * Verifies the browser's answer to the creation options and stores the
     * passkey.
     *
     * @throws PasskeyRejected
     */
    public function register(TenantUser $user, string $optionsJson, string $responseJson, string $name, Request $request): PasskeyCredential
    {
        if (\count($this->of($user)) >= PasskeyCredential::MAX_PER_USER) {
            throw new PasskeyRejected(PasskeyRejected::TOO_MANY);
        }
        try {
            $options = $this->serializer()->deserialize($optionsJson, PublicKeyCredentialCreationOptions::class, 'json');
            $credential = $this->serializer()->deserialize($responseJson, PublicKeyCredential::class, 'json');
            if (!$credential->response instanceof AuthenticatorAttestationResponse || self::userHandle($user) !== $options->user->id) {
                throw new PasskeyRejected(PasskeyRejected::INVALID);
            }
            $record = AuthenticatorAttestationResponseValidator::create($this->ceremonies()->creationCeremony())
                ->check($credential->response, $options, $this->relyingPartyId($request));
        } catch (PasskeyRejected $e) {
            throw $e;
        } catch (\Throwable $e) {
            throw new PasskeyRejected(PasskeyRejected::INVALID, $e);
        }
        $passkey = new PasskeyCredential(
            $user,
            self::encode($record->publicKeyCredentialId),
            $name,
            base64_encode($record->credentialPublicKey),
            self::recordJson($record),
            $record->counter,
            $this->clock->now(),
        );
        try {
            $this->entityManager->persist($passkey);
            $this->entityManager->flush();
        } catch (UniqueConstraintViolationException $e) {
            throw new PasskeyRejected(PasskeyRejected::EXISTS, $e);
        }

        return $passkey;
    }

    /**
     * Options for navigator.credentials.get() with the user's passkeys, as
     * JSON; null when the user has none.
     */
    public function requestOptions(TenantUser $user, Request $request, bool $requireUserVerification = false): ?string
    {
        $passkeys = $this->of($user);
        if ([] === $passkeys) {
            return null;
        }

        return $this->serialize(PublicKeyCredentialRequestOptions::create(
            random_bytes(32),
            $this->relyingPartyId($request),
            array_map(self::descriptor(...), $passkeys),
            $requireUserVerification ? AuthenticatorSelectionCriteria::USER_VERIFICATION_REQUIREMENT_REQUIRED : AuthenticatorSelectionCriteria::USER_VERIFICATION_REQUIREMENT_PREFERRED,
            self::TIMEOUT_MS,
        ));
    }

    /**
     * Request options for a name without passkey sign-in (unknown, no
     * passkeys, not allowed): stable decoy credentials derived from the name
     * and APP_SECRET, shaped like real ones (ADR 0037).
     */
    public function decoyOptions(string $login, Request $request): string
    {
        $generator = new SimpleFakeCredentialGenerator(null, hash_hmac('sha256', 'keystead-passkey-decoys', $this->secret));

        return $this->serialize(PublicKeyCredentialRequestOptions::create(
            random_bytes(32),
            $this->relyingPartyId($request),
            $generator->generate($request, mb_strtolower(trim($login))),
            AuthenticatorSelectionCriteria::USER_VERIFICATION_REQUIREMENT_REQUIRED,
            self::TIMEOUT_MS,
        ));
    }

    /**
     * Verifies the browser's answer to the request options against one of
     * the user's passkeys and records its use (signature counter).
     *
     * @return PasskeyCredential|null the passkey used, null when the answer does not verify
     */
    public function verify(TenantUser $user, string $optionsJson, string $responseJson, Request $request): ?PasskeyCredential
    {
        try {
            $options = $this->serializer()->deserialize($optionsJson, PublicKeyCredentialRequestOptions::class, 'json');
            $credential = $this->serializer()->deserialize($responseJson, PublicKeyCredential::class, 'json');
            if (!$credential->response instanceof AuthenticatorAssertionResponse) {
                return null;
            }
            $passkey = $this->entityManager->getRepository(PasskeyCredential::class)->findOneBy(['user' => $user, 'credentialHash' => PasskeyCredential::hashOf(self::encode($credential->rawId))]);
            if (null === $passkey) {
                return null;
            }
            $record = AuthenticatorAssertionResponseValidator::create($this->ceremonies()->requestCeremony())
                ->check(self::recordOf($passkey, $user), $credential->response, $options, $this->relyingPartyId($request), self::userHandle($user));
        } catch (\Throwable) {
            return null;
        }
        $passkey->used($record->counter, self::recordJson($record), $this->clock->now());
        $this->entityManager->flush();

        return $passkey;
    }

    public function remove(TenantUser $user, string $id): bool
    {
        $passkey = $this->entityManager->getRepository(PasskeyCredential::class)->findOneBy(['user' => $user, 'id' => $id]);
        if (null === $passkey) {
            return false;
        }
        $this->entityManager->remove($passkey);
        $this->entityManager->flush();

        return true;
    }

    /**
     * A stable, opaque user handle: it reveals neither the user id nor the
     * tenant to the authenticator.
     */
    private static function userHandle(TenantUser $user): string
    {
        return hash('sha256', 'keystead-passkey-user:'.$user->tenantId()->value.':'.$user->id(), true);
    }

    private static function descriptor(PasskeyCredential $passkey): PublicKeyCredentialDescriptor
    {
        $record = json_decode($passkey->record(), true);
        $transports = \is_array($record) && \is_array($record['transports'] ?? null) ? array_values(array_filter($record['transports'], \is_string(...))) : [];

        return PublicKeyCredentialDescriptor::create(PublicKeyCredentialDescriptor::CREDENTIAL_TYPE_PUBLIC_KEY, self::decode($passkey->credentialId()), $transports);
    }

    private static function recordJson(CredentialRecord $record): string
    {
        return json_encode([
            'type' => $record->type,
            'transports' => $record->transports,
            'attestation_type' => $record->attestationType,
            'aaguid' => $record->aaguid->toRfc4122(),
            'user_handle' => self::encode($record->userHandle),
            'backup_eligible' => $record->backupEligible,
            'backup_status' => $record->backupStatus,
            'uv_initialized' => $record->uvInitialized,
        ], \JSON_THROW_ON_ERROR);
    }

    private static function recordOf(PasskeyCredential $passkey, TenantUser $user): CredentialRecord
    {
        $data = json_decode($passkey->record(), true, 8, \JSON_THROW_ON_ERROR);
        if (!\is_array($data)) {
            throw new \RuntimeException('Damaged passkey record.');
        }
        $string = static fn (string $key, string $default): string => \is_string($data[$key] ?? null) ? $data[$key] : $default;
        $bool = static fn (string $key): ?bool => \is_bool($data[$key] ?? null) ? $data[$key] : null;

        return CredentialRecord::create(
            self::decode($passkey->credentialId()),
            $string('type', PublicKeyCredentialDescriptor::CREDENTIAL_TYPE_PUBLIC_KEY),
            \is_array($data['transports'] ?? null) ? array_values(array_filter($data['transports'], \is_string(...))) : [],
            $string('attestation_type', 'none'),
            EmptyTrustPath::create(),
            Uuid::fromString($string('aaguid', '00000000-0000-0000-0000-000000000000')),
            self::publicKeyBytes($passkey),
            self::userHandle($user),
            $passkey->signCount(),
            null,
            $bool('backup_eligible'),
            $bool('backup_status'),
            $bool('uv_initialized'),
        );
    }

    private static function publicKeyBytes(PasskeyCredential $passkey): string
    {
        $bytes = base64_decode($passkey->publicKey(), true);

        return false === $bytes ? '' : $bytes;
    }

    private function ceremonies(): CeremonyStepManagerFactory
    {
        $factory = new CeremonyStepManagerFactory();
        $insecure = array_values(array_filter(array_map('trim', explode(',', $this->insecureHosts)), static fn (string $h): bool => '' !== $h));
        if ([] !== $insecure) {
            $factory->setSecuredRelyingPartyId($insecure);
        }

        return $factory;
    }

    private function serializer(): SerializerInterface
    {
        return new WebauthnSerializerFactory(AttestationStatementSupportManager::create([NoneAttestationStatementSupport::create()]))->create();
    }

    private function serialize(object $options): string
    {
        return $this->serializer()->serialize($options, 'json', [
            AbstractObjectNormalizer::SKIP_NULL_VALUES => true,
            JsonEncode::OPTIONS => \JSON_THROW_ON_ERROR | \JSON_UNESCAPED_SLASHES,
        ]);
    }

    private static function encode(string $bytes): string
    {
        return sodium_bin2base64($bytes, \SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING);
    }

    private static function decode(string $text): string
    {
        return sodium_base642bin($text, \SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING);
    }
}
