<?php

namespace Druidvav\AuthBundle\Email;

use Druidvav\AuthBundle\Contract\AuthUserInterface;
use Druidvav\DvEmailBundle\DvEmailAwareTrait;
use Druidvav\DvEmailBundle\Message\Message;

final class AccountEmailFactory
{
    use DvEmailAwareTrait;

    public function registration(AuthUserInterface $user, SignedAccountLink $token, ?string $password = null): Message
    {
        $vars = ['token' => $token];
        if ($password !== null) {
            $vars['password'] = $password;
        }

        return $this->createMessageForUser($user, 'user-registration', $vars);
    }

    public function restore(AuthUserInterface $user, SignedAccountLink $token): Message
    {
        return $this->createMessageForUser($user, 'user-restore', ['token' => $token]);
    }

    public function passwordReset(AuthUserInterface $user): Message
    {
        return $this->createMessageForUser($user, 'user-reset');
    }

    public function changedToNewEmail(AuthUserInterface $user, SignedAccountLink $token): Message
    {
        return $this->createMessageForUser($user, 'user-email-changed', ['token' => $token]);
    }

    public function changedFromOldEmail(AuthUserInterface $user, mixed $oldEmail): Message
    {
        return $this->createMessageForUser($user, 'user-email-changed-old')->setTo($oldEmail);
    }

    public function passwordSetByAdmin(AuthUserInterface $user, mixed $password): Message
    {
        return $this->createMessageForUser($user, 'user-password-admin', ['password' => $password]);
    }
}
