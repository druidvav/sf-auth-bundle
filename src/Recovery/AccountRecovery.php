<?php

namespace Druidvav\AuthBundle\Recovery;

use Doctrine\ORM\EntityManagerInterface;
use Druidvav\AuthBundle\Contract\AccountRecoveryRepositoryInterface;
use Druidvav\AuthBundle\Contract\AuthUserInterface;
use Druidvav\AuthBundle\Email\AccountLinkSigner;
use Druidvav\AuthBundle\Email\AuthMailer;
use Druidvav\AuthBundle\Event\AccountRecoveryEvent;
use Exception;
use Psr\Log\LoggerInterface;
use SensitiveParameter;
use Symfony\Component\PasswordHasher\Hasher\UserPasswordHasherInterface;
use Symfony\Component\Security\Core\Exception\UserNotFoundException;
use Symfony\Component\Security\Core\Signature\Exception\ExpiredSignatureException;
use Symfony\Component\Security\Core\Signature\Exception\InvalidSignatureException;
use Symfony\Contracts\EventDispatcher\EventDispatcherInterface;
use Symfony\Contracts\Translation\TranslatorInterface;

final readonly class AccountRecovery
{
    public function __construct(
        private AccountRecoveryRepositoryInterface $repository,
        private EntityManagerInterface $entityManager,
        private AccountLinkSigner $signer,
        private AuthMailer $mailer,
        private UserPasswordHasherInterface $passwordHasher,
        private EventDispatcherInterface $dispatcher,
        private LoggerInterface $logger,
        private TranslatorInterface $translator,
    ) {}

    public function requestRestore(string $email): void
    {
        $user = $this->repository->findByEmail($email);
        if ($user === null || !$this->canRestore($user)) {
            return;
        }

        try {
            $message = $this->mailer->restore($user, $this->translator->getLocale());
            $this->dispatcher->dispatch(new AccountRecoveryEvent($user), AccountRecoveryEvent::RESTORE_REQUESTED);
            $message->send();
            $this->dispatcher->dispatch(new AccountRecoveryEvent($user), AccountRecoveryEvent::RESTORE_LINK_SENT);
        } catch (Exception $exception) {
            $this->logger->critical('Failed to send or log the password reset request.', ['exception' => $exception]);
        }
    }

    public function getRestoreUser(string $id, string $token): AuthUserInterface
    {
        $user = $this->repository->findById($this->parseUserId($id));
        if ($user === null || !$this->canRestore($user)) {
            throw new UserNotFoundException();
        }

        $this->signer->verifyRestore($user, $token);

        return $user;
    }

    public function restorePassword(AuthUserInterface $user, string $token, #[SensitiveParameter] string $newPassword): void
    {
        $id = $user->getId() ?? throw new UserNotFoundException();
        $error = $this->entityManager->wrapInTransaction(function () use ($id, $user, $token, $newPassword): ?Exception {
            $state = $this->repository->lockAccountRecoveryState($id);
            if ($state === null || !$state->loginAllowed || ($state->password === null && !$state->emailConfirmed)) {
                return new UserNotFoundException();
            }
            if ($state->email !== $user->getEmail() || $state->password !== $user->getPassword()) {
                return new InvalidSignatureException();
            }
            try {
                $this->signer->verifyRestore($user, $token);
            } catch (InvalidSignatureException|ExpiredSignatureException $exception) {
                return $exception;
            }

            $user->setPassword($this->passwordHasher->hashPassword($user, $newPassword));
            $this->dispatcher->dispatch(new AccountRecoveryEvent($user), AccountRecoveryEvent::PASSWORD_CHANGED);

            return null;
        });
        if ($error !== null) {
            throw $error;
        }

        try {
            $this->mailer->passwordReset($user, $this->translator->getLocale())->send();
            $this->dispatcher->dispatch(new AccountRecoveryEvent($user), AccountRecoveryEvent::PASSWORD_CHANGE_NOTICE_SENT);
        } catch (Exception $exception) {
            $this->logger->critical('Failed to send or log the password reset notice.', ['exception' => $exception]);
        }
    }

    public function activate(string $id, string $token): void
    {
        $userId = $this->parseUserId($id);
        $result = $this->entityManager->wrapInTransaction(function () use ($userId, $token): AuthUserInterface|Exception {
            $state = $this->repository->lockAccountRecoveryState($userId);
            $user = $state === null ? null : $this->repository->findById($userId);
            if ($user === null) {
                return new UserNotFoundException();
            }
            if ($state->email !== $user->getEmail() || $state->emailConfirmed !== $user->isEmailConfirmed()) {
                return new InvalidSignatureException();
            }
            try {
                $this->signer->verifyActivation($user, $token);
            } catch (InvalidSignatureException|ExpiredSignatureException $exception) {
                return $exception;
            }

            $user->setEmailConfirmed(true);
            $this->dispatcher->dispatch(new AccountRecoveryEvent($user), AccountRecoveryEvent::EMAIL_CONFIRMING);

            return $user;
        });
        if ($result instanceof Exception) {
            throw $result;
        }

        try {
            $this->dispatcher->dispatch(new AccountRecoveryEvent($result), AccountRecoveryEvent::EMAIL_CONFIRMED);
        } catch (Exception $exception) {
            $this->logger->critical('Failed to record email confirmation.', ['exception' => $exception]);
        }
    }

    public function resendConfirmation(AuthUserInterface $user): bool
    {
        if ($user->isEmailConfirmed()) {
            return false;
        }

        $this->mailer->registration($user, locale: $this->translator->getLocale())->send();
        $this->dispatcher->dispatch(new AccountRecoveryEvent($user), AccountRecoveryEvent::CONFIRMATION_RESENT);

        return true;
    }

    private function canRestore(AuthUserInterface $user): bool
    {
        return $user->isLoginAllowed() && ($user->getPassword() !== null || $user->isEmailConfirmed());
    }

    private function parseUserId(string $id): int
    {
        $userId = filter_var($id, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1, 'max_range' => 2147483647]]);
        if ($userId === false) {
            throw new UserNotFoundException();
        }

        return $userId;
    }
}
