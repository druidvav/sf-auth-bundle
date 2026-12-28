<?php

namespace Druidvav\AuthBundle\OAuth;

final readonly class OAuthState
{
    public function __construct(
        public ?int $userId,
        #[\SensitiveParameter] public ?string $requestToken,
        #[\SensitiveParameter] public ?string $code = null,
        #[\SensitiveParameter] public ?string $user = null,
        private ?string $linkKey = null,
        private ?string $linkProvider = null,
        private ?int $linkExpiresAt = null,
        #[\SensitiveParameter] public ?string $targetPath = null,
    ) {}

    /** @return array{string, int}|null */
    public function linkSourceFor(string $provider): ?array
    {
        if ($this->linkProvider !== $provider || $this->linkKey === null || $this->linkExpiresAt === null) {
            return null;
        }

        return [$this->linkKey, $this->linkExpiresAt];
    }
}
