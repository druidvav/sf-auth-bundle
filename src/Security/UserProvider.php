<?php

namespace Druidvav\AuthBundle\Security;

use Doctrine\ORM\EntityManagerInterface;
use Druidvav\AuthBundle\Contract\AuthUserInterface;
use Druidvav\AuthBundle\Contract\AuthUserRepositoryInterface;
use Symfony\Component\Security\Core\Exception\UnsupportedUserException;
use Symfony\Component\Security\Core\Exception\UserNotFoundException;
use Symfony\Component\Security\Core\User\PasswordAuthenticatedUserInterface;
use Symfony\Component\Security\Core\User\PasswordUpgraderInterface;
use Symfony\Component\Security\Core\User\UserInterface;
use Symfony\Component\Security\Core\User\UserProviderInterface;

/** @implements UserProviderInterface<AuthUserInterface> */
final readonly class UserProvider implements UserProviderInterface, PasswordUpgraderInterface
{
    /** @param class-string<AuthUserInterface> $userClass */
    public function __construct(
        private AuthUserRepositoryInterface $repository,
        private string $userClass,
        private EntityManagerInterface $entityManager,
    ) {}

    public function supportsClass(string $class): bool
    {
        return $class === $this->userClass || is_subclass_of($class, $this->userClass);
    }

    public function loadUserByIdentifier(string $identifier): AuthUserInterface
    {
        return $this->repository->findByEmail($identifier) ?? throw $this->userNotFound($identifier);
    }

    public function refreshUser(UserInterface $user): AuthUserInterface
    {
        $id = $this->requireUserId($user);

        return $this->repository->findById($id) ?? throw $this->userNotFound($user->getUserIdentifier());
    }

    public function upgradePassword(PasswordAuthenticatedUserInterface $user, string $newHashedPassword): void
    {
        $this->requireUserId($user);

        $this->entityManager->wrapInTransaction(function () use ($user, $newHashedPassword): void {
            $user->setPassword($newHashedPassword);
        });
    }

    /** @phpstan-assert AuthUserInterface $user */
    private function requireUserId(UserInterface|PasswordAuthenticatedUserInterface $user): int
    {
        if (!$user instanceof AuthUserInterface || !$this->supportsClass($user::class)) {
            throw new UnsupportedUserException(sprintf('Instances of "%s" are not supported.', $user::class));
        }

        return $user->getId() ?? throw $this->userNotFound($user->getUserIdentifier());
    }

    private function userNotFound(string $identifier): UserNotFoundException
    {
        $exception = new UserNotFoundException(sprintf('Unable to find a user identified by "%s".', $identifier));
        $exception->setUserIdentifier($identifier);

        return $exception;
    }
}
