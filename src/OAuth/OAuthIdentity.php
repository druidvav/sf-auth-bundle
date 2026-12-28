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
    ) {
        if (trim($resourceOwner) === '' || trim($externalId) === '') {
            throw new OAuthExternalIdMissingException();
        }
    }
}
