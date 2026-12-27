<?php

namespace Druidvav\AuthBundle\Email;

use Druidvav\DvEmailBundle\DvEmailAwareTrait;
use Druidvav\DvEmailBundle\Message\Message;
use Druidvav\DvEmailBundle\UserInterface;

final class AccountEmailFactory
{
    use DvEmailAwareTrait;

    public function registration(UserInterface $user, SignedAccountLink $token, ?string $password = null): Message
    {
        $vars = ['token' => $token];
        if ($password !== null) {
            $vars['password'] = $password;
        }

        return $this->createMessageForUser($user, 'user-registration', $vars);
    }

    public function restore(UserInterface $user, SignedAccountLink $token): Message
    {
        return $this->createMessageForUser($user, 'user-restore', ['token' => $token]);
    }

    public function passwordReset(UserInterface $user): Message
    {
        return $this->createMessageForUser($user, 'user-reset');
    }

    public function changedToNewEmail(UserInterface $user, SignedAccountLink $token): Message
    {
        return $this->createMessageForUser($user, 'user-email-changed', ['token' => $token]);
    }

    public function changedFromOldEmail(UserInterface $user, mixed $oldEmail): Message
    {
        return $this->createMessageForUser($user, 'user-email-changed-old')->setTo($oldEmail);
    }

    public function passwordSetByAdmin(UserInterface $user, mixed $password): Message
    {
        return $this->createMessageForUser($user, 'user-password-admin', ['password' => $password]);
    }
}
