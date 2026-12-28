<?php

namespace Druidvav\AuthBundle\Email;

use Druidvav\AuthBundle\Contract\AuthUserInterface;
use Druidvav\AuthBundle\Contract\DeletableUserInterface;
use Druidvav\DvEmailBundle\DvEmailAwareTrait;
use Druidvav\DvEmailBundle\Message\Message;
use LogicException;

final class AccountEmailFactory
{
    use DvEmailAwareTrait;

    public function __construct(private readonly ?EmailContext $emailContext) {}

    public function registration(AuthUserInterface $user, SignedAccountLink $token, ?string $password = null): Message
    {
        $vars = ['token' => $token];
        if ($password !== null) {
            $vars['password'] = $password;
        }

        return $this->createAccountMessage($user, 'user-registration', $vars);
    }

    public function welcome(AuthUserInterface $user): Message
    {
        return $this->createAccountMessage($user, 'user-welcome');
    }

    public function restore(AuthUserInterface $user, SignedAccountLink $token): Message
    {
        return $this->createAccountMessage($user, 'user-restore', ['token' => $token]);
    }

    public function passkeyChanged(AuthUserInterface $user, bool $added): Message
    {
        return $this->createAccountMessage($user, 'user-passkey', ['added' => $added]);
    }

    public function passwordReset(AuthUserInterface $user): Message
    {
        return $this->createAccountMessage($user, 'user-reset');
    }

    public function changedToNewEmail(AuthUserInterface $user, SignedAccountLink $token): Message
    {
        return $this->createAccountMessage($user, 'user-email-changed', ['token' => $token]);
    }

    public function emailChangeRequested(AuthUserInterface $user, string $email, SignedAccountLink $token): Message
    {
        return $this->createAccountMessage($user, 'user-email-change-requested', [
            'new_email' => $email,
            'token' => $token,
        ])->setTo($email);
    }

    public function changedFromOldEmail(AuthUserInterface $user, mixed $oldEmail): Message
    {
        return $this->createAccountMessage($user, 'user-email-changed-old')->setTo($oldEmail);
    }

    public function accountDeletionScheduled(DeletableUserInterface $user): Message
    {
        return $this->createAccountMessage($user, 'user-remove');
    }

    public function passwordSetByAdmin(AuthUserInterface $user, mixed $password): Message
    {
        return $this->createAccountMessage($user, 'user-password-admin', ['password' => $password]);
    }

    private function createAccountMessage(AuthUserInterface $user, string $template, array $vars = []): Message
    {
        $vars['email_context'] = $this->emailContext ?? throw new LogicException(
            'Configure "dv_auth.email" before creating account emails.',
        );

        return $this->createMessageForUser($user, $template, $vars);
    }
}
