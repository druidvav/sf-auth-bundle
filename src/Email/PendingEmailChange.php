<?php

namespace Druidvav\AuthBundle\Email;

use Druidvav\AuthBundle\Contract\AuthUserInterface;
use Symfony\Component\Security\Core\User\UserInterface;

/** @internal Supplies the signature properties for an email change. */
final readonly class PendingEmailChange implements UserInterface
{
    public function __construct(public AuthUserInterface $user, public string $newEmail) {}

    public function getUserIdentifier(): string
    {
        return $this->user->getUserIdentifier();
    }

    public function getRoles(): array
    {
        return [];
    }

    public function eraseCredentials(): void {}
}
