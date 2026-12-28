<?php

namespace Druidvav\AuthBundle\Account;

use Doctrine\DBAL\Exception\UniqueConstraintViolationException;
use Doctrine\ORM\EntityManagerInterface;
use Druidvav\AuthBundle\Contract\AccountRecoveryRepositoryInterface;
use Druidvav\AuthBundle\Contract\RegistrationUserInterface;
use Druidvav\AuthBundle\Email\AccountLinkSigner;
use Druidvav\AuthBundle\Email\AuthMailer;
use Druidvav\AuthBundle\Event\AccountPasswordChangedEvent;
use Druidvav\AuthBundle\Event\AccountUpdatedEvent;
use Druidvav\AuthBundle\Recovery\AccountRecoveryState;
use Druidvav\DvEmailBundle\Message\Message;
use Exception;
use InvalidArgumentException;
use Psr\Log\LoggerInterface;
use SensitiveParameter;
use Symfony\Component\PasswordHasher\Hasher\UserPasswordHasherInterface;
use Symfony\Component\Security\Core\Exception\AccessDeniedException;
use Symfony\Component\Security\Core\Exception\BadCredentialsException;
use Symfony\Component\Security\Core\Signature\Exception\ExpiredSignatureException;
use Symfony\Component\Security\Core\Signature\Exception\InvalidSignatureException;
use Symfony\Component\Validator\Constraints\Email;
use Symfony\Component\Validator\Validator\ValidatorInterface;
use Symfony\Contracts\EventDispatcher\EventDispatcherInterface;
use Symfony\Contracts\Translation\TranslatorInterface;
use Throwable;

final readonly class AccountService
{
    public function __construct(
        private AccountRecoveryRepositoryInterface $repository,
        private EntityManagerInterface $entityManager,
        private ?AccountLinkSigner $signer,
        private ?AuthMailer $mailer,
        private UserPasswordHasherInterface $passwordHasher,
        private EventDispatcherInterface $dispatcher,
        private LoggerInterface $logger,
        private TranslatorInterface $translator,
        private ValidatorInterface $validator,
    ) {}

    public function update(
        RegistrationUserInterface $user,
        string $email,
        #[SensitiveParameter] string $currentPassword,
        bool $fullyAuthenticated,
    ): bool {
        $id = $user->getId() ?? throw new AccessDeniedException();
        if ($this->mailer !== null) {
            $email = mb_strtolower(trim($email), 'UTF-8');
            if ($email === '' || count($this->validator->validate($email, new Email(mode: Email::VALIDATION_MODE_STRICT))) > 0) {
                throw new InvalidArgumentException('A valid email address is required.');
            }
        } elseif ($email !== $user->getEmail()) {
            throw new AccessDeniedException();
        }

        // A rejected request must not flush the profile fields already mapped by the form.
        try {
            $message = $this->entityManager->getConnection()->transactional(
                function () use ($id, $user, $email, $currentPassword, $fullyAuthenticated): ?Message {
                    $state = $this->repository->lockAccountRecoveryState($id);
                    if (!$this->matchesCurrentState($user, $state)) {
                        throw new AccessDeniedException();
                    }

                    $message = null;
                    if ($this->mailer !== null && $email !== mb_strtolower($user->getEmail(), 'UTF-8')) {
                        if (!$fullyAuthenticated) {
                            throw new AccessDeniedException();
                        }
                        if ($user->getPassword() !== null) {
                            $this->requireCurrentPassword($user, $currentPassword);
                        }
                        if ($this->repository->findByEmail($email) !== null) {
                            throw new EmailAlreadyUsedException();
                        }

                        $message = $this->mailer->emailChangeRequested($user, $email, $this->translator->getLocale());
                    }

                    $this->dispatcher->dispatch(new AccountUpdatedEvent($user));
                    $this->entityManager->flush();

                    return $message;
                },
            );
        } catch (AccessDeniedException|BadCredentialsException|EmailAlreadyUsedException $exception) {
            throw $exception;
        } catch (Throwable $exception) {
            $this->entityManager->close();
            throw $exception;
        }

        if ($message === null) {
            return false;
        }

        try {
            $message->send();
        } catch (Exception $exception) {
            $this->logger->critical('Failed to send the email change confirmation.', ['exception' => $exception]);
            throw new EmailChangeDeliveryException(previous: $exception);
        }

        return true;
    }

    public function changePassword(
        RegistrationUserInterface $user,
        #[SensitiveParameter] string $currentPassword,
        #[SensitiveParameter] string $newPassword,
    ): void {
        $id = $user->getId() ?? throw new AccessDeniedException();
        if ($newPassword === '') {
            throw new InvalidArgumentException('A new password is required.');
        }

        $error = $this->entityManager->wrapInTransaction(function () use ($id, $user, $currentPassword, $newPassword): ?Exception {
            $state = $this->repository->lockAccountRecoveryState($id);
            if (!$this->matchesCurrentState($user, $state) || $user->getPassword() === null) {
                return new AccessDeniedException();
            }
            try {
                $this->requireCurrentPassword($user, $currentPassword);
            } catch (BadCredentialsException $exception) {
                return $exception;
            }

            $user->setPassword($this->passwordHasher->hashPassword($user, $newPassword));
            $this->dispatcher->dispatch(new AccountPasswordChangedEvent($user));

            return null;
        });
        if ($error !== null) {
            throw $error;
        }

        try {
            $this->mailer?->passwordReset($user, $this->translator->getLocale())->send();
        } catch (Exception $exception) {
            $this->logger->critical('Failed to send the password change notice.', ['exception' => $exception]);
        }
    }

    public function canConfirmEmail(int $id, string $email, string $token): bool
    {
        if ($this->mailer === null) {
            return false;
        }

        $user = $this->repository->findById($id);

        return $user instanceof RegistrationUserInterface && $this->isValidEmailChange($user, $email, $token);
    }

    public function confirmEmail(int $id, string $email, string $token): bool
    {
        if ($this->mailer === null) {
            return false;
        }

        $user = $this->repository->findById($id);
        if (!$user instanceof RegistrationUserInterface || !$this->isValidEmailChange($user, $email, $token)) {
            return false;
        }

        $oldEmail = $user->getEmail();
        $wasEmailConfirmed = $user->isEmailConfirmed();
        try {
            $changed = $this->entityManager->wrapInTransaction(function () use ($id, $user, $email, $token): bool {
                $state = $this->repository->lockAccountRecoveryState($id);
                if (!$this->matchesCurrentState($user, $state)
                    || !$this->isValidEmailChange($user, $email, $token)
                    || $this->repository->findByEmail($email) !== null
                ) {
                    return false;
                }

                $user->setEmail($email);
                $user->setEmailConfirmed(true);
                $this->dispatcher->dispatch(new AccountUpdatedEvent($user));

                return true;
            });
        } catch (Throwable $exception) {
            $user->setEmail($oldEmail);
            $user->setEmailConfirmed($wasEmailConfirmed);
            if ($exception instanceof UniqueConstraintViolationException) {
                return false;
            }

            throw $exception;
        }
        if (!$changed) {
            return false;
        }

        try {
            $this->mailer->changedFromOldEmail($user, $oldEmail)->send();
        } catch (Exception $exception) {
            $this->logger->critical('Failed to send the email change notice.', ['exception' => $exception]);
        }

        return true;
    }

    private function matchesCurrentState(RegistrationUserInterface $user, ?AccountRecoveryState $state): bool
    {
        return $state !== null
            && $state->loginAllowed
            && $user->isLoginAllowed()
            && $state->email === $user->getEmail()
            && $state->password === $user->getPassword()
            && $state->emailConfirmed === $user->isEmailConfirmed();
    }

    private function requireCurrentPassword(RegistrationUserInterface $user, #[SensitiveParameter] string $password): void
    {
        if ($password === '' || !$this->passwordHasher->isPasswordValid($user, $password)) {
            throw new BadCredentialsException();
        }
    }

    private function isValidEmailChange(RegistrationUserInterface $user, string $email, string $token): bool
    {
        if ($this->signer === null || !$user->isLoginAllowed() || $email === $user->getEmail()) {
            return false;
        }

        try {
            $this->signer->verifyEmailChange($user, $email, $token);
        } catch (InvalidSignatureException|ExpiredSignatureException) {
            return false;
        }

        return true;
    }
}
