<?php

namespace Druidvav\AuthBundle\Passkey;

use Webauthn\PublicKeyCredentialCreationOptions;
use Webauthn\PublicKeyCredentialRequestOptions;

/** @internal */
final readonly class PasskeyChallenge
{
    public function __construct(
        public PublicKeyCredentialCreationOptions|PublicKeyCredentialRequestOptions $options,
        public string $purpose,
        public string $sessionDigest,
        public ?int $userId,
        public ?string $signupEmail,
        public int $expiresAt,
    ) {
    }
}
