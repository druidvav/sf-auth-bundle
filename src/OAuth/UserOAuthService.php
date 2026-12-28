<?php

namespace Druidvav\AuthBundle\OAuth;

use DateTime;
use Doctrine\ORM\NonUniqueResultException;
use Druidvav\AuthBundle\Contract\AuthUserInterface;
use Druidvav\AuthBundle\Contract\LocaleAwareUserInterface;
use Druidvav\AuthBundle\Contract\OAuthAccountStorageInterface;
use Druidvav\AuthBundle\Contract\OAuthUserInterface;
use Druidvav\AuthBundle\Email\AuthMailer;
use Druidvav\AuthBundle\Entity\AbstractUserOAuth;
use Druidvav\AuthBundle\Event\OAuthUserRegistered;
use Druidvav\AuthBundle\Exception\OAuthAccountException;
use Druidvav\AuthBundle\Exception\OAuthEmailMissingException;
use Druidvav\AuthBundle\Exception\OAuthLinkedToAnotherUserException;
use Druidvav\AuthBundle\Repository\UserOAuthRepository;
use Exception;
use InvalidArgumentException;
use Psr\Log\LoggerInterface;
use Symfony\Component\Mailer\Exception\UnexpectedResponseException;
use Symfony\Component\Validator\Constraints\Email;
use Symfony\Component\Validator\Validator\ValidatorInterface;
use Symfony\Contracts\EventDispatcher\EventDispatcherInterface;

final class UserOAuthService implements OAuthAccountStorageInterface
{
    public function __construct(
        private readonly UserOAuthRepository $repository,
        private readonly ValidatorInterface $validator,
        private readonly ?AuthMailer $authMailer,
        private readonly EventDispatcherInterface $eventDispatcher,
        private readonly LoggerInterface $logger,
        private readonly bool $allowRegistration = false,
    ) {
    }

    public function findLinkedUser(OAuthIdentity $identity): ?OAuthUserInterface
    {
        return $this->findLink($identity)?->getUser();
    }

    public function findUserByEmail(string $email): ?OAuthUserInterface
    {
        try {
            return $this->repository->findUserByEmail($email);
        } catch (NonUniqueResultException $exception) {
            throw new OAuthAccountException(previous: $exception);
        }
    }

    public function registerUser(
        string $email,
        string $locale,
        OAuthIdentity $identity,
        string $service,
        array $tokens,
    ): OAuthUserInterface {
        if (!$this->allowRegistration || $this->authMailer === null) {
            throw new OAuthAccountException();
        }
        if (trim($email) === '' || count($this->validator->validate($email, new Email(mode: Email::VALIDATION_MODE_STRICT))) > 0) {
            throw new OAuthEmailMissingException();
        }

        $email = mb_strtolower($email, 'UTF-8');
        if ($this->findUserByEmail($email) !== null) {
            throw new OAuthAccountException();
        }

        $user = $this->repository->createUser();
        if ($user->getPassword() !== null) {
            throw new OAuthAccountException('A newly constructed OAuth user must have no password.');
        }
        $user->setEmail($email);
        $user->setEmailConfirmed($identity->matchesAuthoritativeEmail($email));
        if ($user instanceof LocaleAwareUserInterface) {
            $user->setLocale($locale);
        }
        if ($identity->name !== null && $identity->name !== '') {
            $user->setFullName($identity->name);
        }

        $link = $this->repository->createLink($user);
        $this->populateLink($link, $identity, $service, $tokens);
        try {
            $this->repository->saveRegistration($user, $link);
        } catch (Exception $exception) {
            $this->logger->critical('Failed to register the OAuth account.', ['exception' => $exception]);
            throw new OAuthAccountException(previous: $exception);
        }

        try {
            $this->eventDispatcher->dispatch(new OAuthUserRegistered($user));
        } catch (Exception $exception) {
            $this->logger->error('Failed to handle the OAuth user registration event.', ['exception' => $exception]);
        }

        if ($user->isEmailConfirmed()) {
            try {
                $this->authMailer->welcome($user, $locale)->send();
            } catch (Exception $exception) {
                $this->logger->error('Failed to send the OAuth welcome email.', ['exception' => $exception]);
            }

            return $user;
        }

        try {
            $this->authMailer->registration($user, locale: $locale)->send();
        } catch (UnexpectedResponseException $exception) {
            throw new OAuthAccountException(previous: $exception);
        } catch (Exception $exception) {
            $this->logger->critical('Failed to send the registration email.', ['exception' => $exception]);
            throw new OAuthAccountException(previous: $exception);
        }

        return $user;
    }

    public function saveLink(
        AuthUserInterface $user,
        OAuthIdentity $identity,
        string $service,
        array $tokens,
        bool $isLogin,
    ): void {
        if (!$user instanceof OAuthUserInterface || $user->getId() === null) {
            throw new InvalidArgumentException('Expected a persisted OAuth user.');
        }

        $link = $this->findLink($identity);
        $existingLink = $link !== null;
        if ($link === null) {
            $link = $this->repository->createLink($user);
        } elseif ($link->getUser()->getId() !== $user->getId()) {
            throw new OAuthLinkedToAnotherUserException();
        } else {
            $link->setUpdatedTime(new DateTime());
        }

        $this->populateLink($link, $identity, $service, $tokens);
        if ($isLogin && !$user->getFullName() && $identity->name !== null && $identity->name !== '') {
            $user->setFullName($identity->name);
        }

        if ($isLogin
            && $existingLink
            && !$user->isEmailConfirmed()
            && $identity->matchesAuthoritativeEmail($user->getEmail())
        ) {
            $this->repository->saveLinkAndConfirmEmail($link, $identity);

            return;
        }

        $this->repository->saveLink($link);
    }

    public function removeLink(AuthUserInterface $user, string $id): bool
    {
        if (!$user instanceof OAuthUserInterface) {
            return false;
        }

        $linkId = filter_var($id, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);
        if ($linkId === false) {
            return false;
        }

        return $this->repository->removeLink($user, $linkId);
    }

    private function findLink(OAuthIdentity $identity): ?AbstractUserOAuth
    {
        try {
            return $this->repository->findLink($identity->resourceOwner, $identity->externalId);
        } catch (NonUniqueResultException $exception) {
            throw new OAuthLinkedToAnotherUserException(previous: $exception);
        }
    }

    private function populateLink(AbstractUserOAuth $link, OAuthIdentity $identity, string $service, array $tokens): void
    {
        $link->setResourceOwner($identity->resourceOwner);
        $link->setExternalId($identity->externalId);
        $link->setService($service);
        $link->setExternalName($identity->name ?? '');
        $link->setExternalEmail($identity->email ?? $link->getExternalEmail() ?? '');
        $link->setAccessToken($tokens);
    }
}
