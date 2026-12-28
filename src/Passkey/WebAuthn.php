<?php

namespace Druidvav\AuthBundle\Passkey;

use Cose\Algorithms;
use ParagonIE\ConstantTime\Base64UrlSafe;
use Symfony\Component\Serializer\Normalizer\DenormalizerInterface;
use Symfony\Component\Serializer\Normalizer\NormalizerInterface;
use Throwable;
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

/** @internal */
final readonly class WebAuthn
{
    private DenormalizerInterface&NormalizerInterface $serializer;
    private AuthenticatorAssertionResponseValidator $assertionValidator;
    private AuthenticatorAttestationResponseValidator $attestationValidator;

    public function __construct(private PasskeyConfiguration $configuration)
    {
        $attestation = new AttestationStatementSupportManager([new NoneAttestationStatementSupport()]);
        $this->serializer = (new WebauthnSerializerFactory($attestation))->create();
        $ceremonies = new CeremonyStepManagerFactory();
        $ceremonies->setAllowedOrigins($configuration->origins);
        $ceremonies->setAttestationStatementSupportManager($attestation);
        $this->assertionValidator = AuthenticatorAssertionResponseValidator::create($ceremonies->requestCeremony());
        $this->attestationValidator = AuthenticatorAttestationResponseValidator::create($ceremonies->creationCeremony());
    }

    /** @param list<string> $excludedIds Encoded credential IDs. */
    public function creationOptions(
        string $email,
        string $displayName,
        string $userHandle,
        array $excludedIds,
    ): PublicKeyCredentialCreationOptions {
        return PublicKeyCredentialCreationOptions::create(
            PublicKeyCredentialRpEntity::create($this->configuration->rpName, $this->configuration->rpId),
            PublicKeyCredentialUserEntity::create($email, $userHandle, $displayName),
            random_bytes(32),
            [
                PublicKeyCredentialParameters::create(
                    PublicKeyCredentialDescriptor::CREDENTIAL_TYPE_PUBLIC_KEY,
                    Algorithms::COSE_ALGORITHM_ES256,
                ),
                PublicKeyCredentialParameters::create(
                    PublicKeyCredentialDescriptor::CREDENTIAL_TYPE_PUBLIC_KEY,
                    Algorithms::COSE_ALGORITHM_RS256,
                ),
            ],
            AuthenticatorSelectionCriteria::create(
                userVerification: AuthenticatorSelectionCriteria::USER_VERIFICATION_REQUIREMENT_REQUIRED,
                residentKey: AuthenticatorSelectionCriteria::RESIDENT_KEY_REQUIREMENT_REQUIRED,
            ),
            PublicKeyCredentialCreationOptions::ATTESTATION_CONVEYANCE_PREFERENCE_NONE,
            excludeCredentials: array_map(
                static fn (string $id): PublicKeyCredentialDescriptor => PublicKeyCredentialDescriptor::create(
                    PublicKeyCredentialDescriptor::CREDENTIAL_TYPE_PUBLIC_KEY,
                    Base64UrlSafe::decodeNoPadding($id),
                ),
                $excludedIds,
            ),
            timeout: PasskeyChallengeStore::TTL * 1000,
        );
    }

    public function requestOptions(): PublicKeyCredentialRequestOptions
    {
        return PublicKeyCredentialRequestOptions::create(
            random_bytes(32),
            $this->configuration->rpId,
            userVerification: PublicKeyCredentialRequestOptions::USER_VERIFICATION_REQUIREMENT_REQUIRED,
            timeout: PasskeyChallengeStore::TTL * 1000,
        );
    }

    public function publicOptions(PublicKeyCredentialCreationOptions|PublicKeyCredentialRequestOptions $options): array
    {
        return $this->serializer->normalize($options);
    }

    public function readCredential(#[\SensitiveParameter] array $input): PublicKeyCredential
    {
        try {
            $credential = $this->serializer->denormalize($input, PublicKeyCredential::class);
        } catch (Throwable $exception) {
            throw new PasskeyException('Invalid passkey response.', previous: $exception);
        }

        $clientData = $credential->response->clientDataJSON;
        if (
            $credential->rawId === ''
            || strlen($credential->rawId) > 1023
            || !in_array($clientData->origin, $this->configuration->origins, true)
            || $clientData->crossOrigin
            || $clientData->topOrigin !== null
        ) {
            throw new PasskeyException('Invalid passkey response.');
        }

        return $credential;
    }

    public function register(PublicKeyCredential $credential, PublicKeyCredentialCreationOptions $options): array
    {
        if (
            !$credential->response instanceof AuthenticatorAttestationResponse
            || $options->rp->id !== $this->configuration->rpId
        ) {
            throw new PasskeyException('Invalid passkey registration.');
        }

        try {
            $record = $this->attestationValidator->check($credential->response, $options, $this->configuration->rpId);
            if (!hash_equals($credential->rawId, $record->publicKeyCredentialId)) {
                throw new PasskeyException('Passkey credential ID does not match the attestation.');
            }

            return $this->serializer->normalize($record);
        } catch (Throwable $exception) {
            throw new PasskeyException('Invalid passkey registration.', previous: $exception);
        }
    }

    public function authenticate(
        PublicKeyCredential $credential,
        PublicKeyCredentialRequestOptions $options,
        array $credentialSource,
        string $userHandle,
    ): array {
        if (
            !$credential->response instanceof AuthenticatorAssertionResponse
            || $options->rpId !== $this->configuration->rpId
        ) {
            throw new PasskeyException('Invalid passkey assertion.');
        }

        try {
            $record = $this->serializer->denormalize($credentialSource, CredentialRecord::class);
            if (
                $record->rpId !== $this->configuration->rpId
                || !hash_equals($record->publicKeyCredentialId, $credential->rawId)
                || !hash_equals(Base64UrlSafe::encodeUnpadded($record->userHandle), $userHandle)
            ) {
                throw new PasskeyException('Passkey credential record does not match the assertion.');
            }

            $updated = $this->assertionValidator->check(
                $record,
                $credential->response,
                $options,
                $this->configuration->rpId,
                null,
            );

            return $this->serializer->normalize($updated);
        } catch (Throwable $exception) {
            throw new PasskeyException('Invalid passkey assertion.', previous: $exception);
        }
    }
}
