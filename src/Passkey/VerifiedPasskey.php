<?php

namespace Druidvav\AuthBundle\Passkey;

/** @internal */
final readonly class VerifiedPasskey
{
    public function __construct(
        public string $credentialId,
        public string $userHandle,
        public array $credentialSource,
        public ?int $userId,
        public ?string $signupEmail,
    ) {
    }
}
