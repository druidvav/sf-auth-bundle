<?php

namespace Druidvav\AuthBundle\Registration;

use Closure;
use Doctrine\DBAL\Exception\UniqueConstraintViolationException;
use Doctrine\ORM\EntityManagerInterface;
use Druidvav\AuthBundle\Contract\AuthUserRepositoryInterface;
use Druidvav\AuthBundle\Contract\LocaleAwareUserInterface;
use Druidvav\AuthBundle\Contract\RegistrationUserInterface;
use Druidvav\AuthBundle\Email\AuthMailer;
use Druidvav\AuthBundle\Event\UserRegistrationEvent;
use Druidvav\AuthBundle\Passkey\PasskeyService;
use Druidvav\AuthBundle\Passkey\VerifiedPasskey;
use Druidvav\AuthBundle\Security\ProgrammaticLogin;
use Exception;
use Psr\Log\LoggerInterface;
use SensitiveParameter;
use Symfony\Component\PasswordHasher\Hasher\UserPasswordHasherInterface;
use Symfony\Component\Security\Core\Exception\UserNotFoundException;
use Symfony\Contracts\EventDispatcher\EventDispatcherInterface;
use Symfony\Contracts\Translation\TranslatorInterface;

final readonly class RegistrationService
{
    public function __construct(
        private AuthUserRepositoryInterface $repository,
        private EntityManagerInterface $entityManager,
        private UserPasswordHasherInterface $passwordHasher,
        private EventDispatcherInterface $dispatcher,
        private AuthMailer $mailer,
        private ProgrammaticLogin $programmaticLogin,
        private TranslatorInterface $translator,
        private LoggerInterface $logger,
    ) {
    }

    public function register(RegistrationUserInterface $user, #[SensitiveParameter] string $password): RegistrationResult
    {
        if ($password === '') {
            return RegistrationResult::Failed;
        }

        return $this->createAccount($user, password: $password);
    }

    public function registerWithPasskey(
        RegistrationUserInterface $user,
        PasskeyService $passkeys,
        VerifiedPasskey $passkey,
        string $name,
    ): RegistrationResult {
        if ($user->getId() !== null || $user->getPassword() !== null) {
            return RegistrationResult::Failed;
        }

        return $this->createAccount($user, saveCredential: function () use ($user, $passkeys, $passkey, $name): void {
            $passkeys->saveRegistration($user, $passkey, $name);
        });
    }

    public function emailAlreadyRegistered(string $email): bool
    {
        return $this->repository->findByEmail($this->normalizeEmail($email)) !== null;
    }

    private function createAccount(
        RegistrationUserInterface $user,
        #[SensitiveParameter] ?string $password = null,
        ?Closure $saveCredential = null,
    ): RegistrationResult {
        try {
            $user->setEmail($this->normalizeEmail($user->getEmail()));
            if ($this->repository->findByEmail($user->getEmail()) !== null) {
                return RegistrationResult::DuplicateEmail;
            }

            if ($password !== null) {
                $user->setPassword($this->passwordHasher->hashPassword($user, $password));
            }
            $locale = $this->translator->getLocale();
            $this->entityManager->wrapInTransaction(function () use ($user, $locale, $saveCredential): void {
                if ($user instanceof LocaleAwareUserInterface) {
                    $user->setLocale($locale);
                }
                $this->entityManager->persist($user);
                $saveCredential?->__invoke();
                $this->dispatcher->dispatch(new UserRegistrationEvent($user));
            });
        } catch (UniqueConstraintViolationException $exception) {
            if ($saveCredential !== null && str_contains($exception->getMessage(), 'user_passkey_credential_id_unique')) {
                $this->logger->critical('Failed to register the passkey.', ['exception' => $exception]);

                return RegistrationResult::Failed;
            }

            return RegistrationResult::DuplicateEmail;
        } catch (Exception $exception) {
            $this->logger->critical('Failed to register the account.', ['exception' => $exception]);

            return RegistrationResult::Failed;
        }

        try {
            $this->mailer->registration($user, locale: $locale)->send();
        } catch (Exception $exception) {
            $this->logger->critical('Failed to send the registration email.', ['exception' => $exception]);

            return RegistrationResult::MailFailed;
        }

        try {
            $this->programmaticLogin->authenticate($user, recentAuthentication: true);
        } catch (UserNotFoundException) {
            // The account was registered even if the application prevents immediate sign-in.
        }

        return RegistrationResult::Success;
    }

    private function normalizeEmail(string $email): string
    {
        return mb_strtolower(trim($email), 'UTF-8');
    }
}
