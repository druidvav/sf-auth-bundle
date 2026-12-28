<?php

namespace Druidvav\AuthBundle\Email;

use Druidvav\AuthBundle\Contract\AuthUserInterface;
use Druidvav\AuthBundle\Contract\DeletableUserInterface;
use Druidvav\DvEmailBundle\Message\Message;

final readonly class AuthMailer
{
    public function __construct(
        private AccountEmailFactory $factory,
        private AccountLinkSigner $signer,
    ) {}

    public function registration(AuthUserInterface $user, #[\SensitiveParameter] string $password = '', ?string $locale = null): Message
    {
        return $this->factory
            ->registration($user, $this->signer->activation($user), $password)
            ->setLocale($locale ?? $user->getLocale());
    }

    public function welcome(AuthUserInterface $user, ?string $locale = null): Message
    {
        return $this->factory
            ->welcome($user)
            ->setLocale($locale ?? $user->getLocale());
    }

    public function registrationPreview(AuthUserInterface $user, ?string $locale = null): Message
    {
        return $this->factory
            ->registration($user, SignedAccountLink::preview(), '')
            ->setLocale($locale ?? $user->getLocale());
    }

    public function restore(AuthUserInterface $user, ?string $locale = null): Message
    {
        return $this->factory
            ->restore($user, $this->signer->restore($user))
            ->setLocale($locale ?? $user->getLocale());
    }

    public function passkeyChanged(AuthUserInterface $user, bool $added, ?string $locale = null): Message
    {
        return $this->factory
            ->passkeyChanged($user, $added)
            ->setLocale($locale ?? $user->getLocale());
    }

    public function passwordReset(AuthUserInterface $user, ?string $locale = null): Message
    {
        return $this->factory
            ->passwordReset($user)
            ->setLocale($locale ?? $user->getLocale());
    }

    public function changedToNewEmail(AuthUserInterface $user, ?string $locale = null): Message
    {
        return $this->factory
            ->changedToNewEmail($user, $this->signer->activation($user))
            ->setLocale($locale ?? $user->getLocale());
    }

    public function emailChangeRequested(AuthUserInterface $user, string $email, ?string $locale = null): Message
    {
        return $this->factory
            ->emailChangeRequested($user, $email, $this->signer->emailChange($user, $email))
            ->setLocale($locale ?? $user->getLocale());
    }

    public function changedFromOldEmail(AuthUserInterface $user, string $oldEmail): Message
    {
        return $this->factory->changedFromOldEmail($user, $oldEmail);
    }

    public function accountDeletionScheduled(DeletableUserInterface $user, ?string $locale = null): Message
    {
        return $this->factory
            ->accountDeletionScheduled($user)
            ->setLocale($locale ?? $user->getLocale());
    }

    public function passwordSetByAdmin(AuthUserInterface $user, #[\SensitiveParameter] string $password): Message
    {
        return $this->factory->passwordSetByAdmin($user, $password);
    }
}
