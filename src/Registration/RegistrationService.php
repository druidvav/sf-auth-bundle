<?php

namespace Druidvav\AuthBundle\Registration;

use Doctrine\DBAL\Exception\UniqueConstraintViolationException;
use Doctrine\ORM\EntityManagerInterface;
use Druidvav\AuthBundle\Contract\AuthUserRepositoryInterface;
use Druidvav\AuthBundle\Contract\LocaleAwareUserInterface;
use Druidvav\AuthBundle\Contract\RegistrationUserInterface;
use Druidvav\AuthBundle\Email\AuthMailer;
use Druidvav\AuthBundle\Event\UserRegistrationEvent;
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

        try {
            $user->setEmail(mb_strtolower(trim($user->getEmail()), 'UTF-8'));
            if ($this->repository->findByEmail($user->getEmail()) !== null) {
                return RegistrationResult::DuplicateEmail;
            }

            $user->setPassword($this->passwordHasher->hashPassword($user, $password));
            $locale = $this->translator->getLocale();
            $this->entityManager->wrapInTransaction(function () use ($user, $locale): void {
                if ($user instanceof LocaleAwareUserInterface) {
                    $user->setLocale($locale);
                }
                $this->entityManager->persist($user);
                $this->dispatcher->dispatch(new UserRegistrationEvent($user));
            });
        } catch (UniqueConstraintViolationException) {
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
            $this->programmaticLogin->authenticate($user);
        } catch (UserNotFoundException) {
            // The account was registered even if the application prevents immediate sign-in.
        }

        return RegistrationResult::Success;
    }
}
