<?php

namespace Druidvav\AuthBundle\OAuth;

use Druidvav\AuthBundle\Exception\OAuthExternalIdMissingException;

final readonly class OAuthIdentity
{
    public function __construct(
        public string $resourceOwner,
        public string $externalId,
        public ?string $name,
        public ?string $email,
        public bool $emailVerified,
        public bool $emailAuthoritative = false,
    ) {
        if (trim($resourceOwner) === '' || trim($externalId) === '') {
            throw new OAuthExternalIdMissingException();
        }
    }

    public function matchesAuthoritativeEmail(string $email): bool
    {
        return $this->emailVerified
            && $this->emailAuthoritative
            && $this->email !== null
            && trim($this->email) !== ''
            && mb_strtolower(trim($this->email), 'UTF-8') === mb_strtolower(trim($email), 'UTF-8');
    }
}
