<?php

namespace Druidvav\AuthBundle\Repository;

use Doctrine\DBAL\LockMode;
use Doctrine\ORM\EntityManagerInterface;
use Doctrine\ORM\Query;
use Doctrine\Persistence\ManagerRegistry;
use Druidvav\AuthBundle\Contract\OAuthUserInterface;
use Druidvav\AuthBundle\Entity\AbstractUserOAuth;
use Druidvav\AuthBundle\Exception\OAuthAccountException;
use Druidvav\AuthBundle\OAuth\OAuthIdentity;
use Druidvav\AuthBundle\OAuth\OAuthProviders;
use LogicException;
use Throwable;

class UserOAuthRepository
{
    /**
     * @param class-string<OAuthUserInterface> $userClass
     * @param class-string<AbstractUserOAuth> $linkClass
     */
    public function __construct(
        private readonly ManagerRegistry $registry,
        private readonly string $userClass,
        private readonly string $linkClass,
        private readonly OAuthProviders $providers,
    ) {
    }

    public function createUser(): OAuthUserInterface
    {
        return new ($this->userClass)();
    }

    public function createLink(OAuthUserInterface $user): AbstractUserOAuth
    {
        return (new ($this->linkClass)())->setUser($user);
    }

    /** @return list<AbstractUserOAuth> */
    public function findLinks(OAuthUserInterface $user): array
    {
        $services = $this->providers->names();
        if ($services === [] || $user->getId() === null) {
            return [];
        }

        return $this->getEntityManager()->getRepository($this->linkClass)->findBy(
            ['user' => $user, 'service' => $services],
            ['id' => 'ASC'],
        );
    }

    public function findLink(string $resourceOwner, string $externalId): ?AbstractUserOAuth
    {
        return $this->getEntityManager()->createQueryBuilder()
            ->select('link')
            ->from($this->linkClass, 'link')
            ->where('link.resourceOwner = :resourceOwner')
            ->andWhere('link.externalId = :externalId')
            ->setParameter('resourceOwner', $resourceOwner)
            ->setParameter('externalId', $externalId)
            ->getQuery()
            ->getOneOrNullResult();
    }

    public function findUserByEmail(string $email): ?OAuthUserInterface
    {
        return $this->getEntityManager()->createQueryBuilder()
            ->select('account')
            ->from($this->userClass, 'account')
            ->where('lower(account.email) = lower(:email)')
            ->setParameter('email', $email)
            ->getQuery()
            ->getOneOrNullResult();
    }

    public function saveRegistration(OAuthUserInterface $user, AbstractUserOAuth $link): void
    {
        $em = $this->getEntityManager();
        $em->persist($user);
        $em->persist($link);
        $em->flush();
    }

    public function saveLink(AbstractUserOAuth $link): void
    {
        $em = $this->getEntityManager();
        $em->persist($link);
        $em->flush();
    }

    public function saveLinkAndConfirmEmail(AbstractUserOAuth $link, OAuthIdentity $identity): void
    {
        $em = $this->getEntityManager();
        $user = $link->getUser();
        $wasConfirmed = $user->isEmailConfirmed();

        try {
            $em->wrapInTransaction(function () use ($em, $link, $user, $identity): void {
                // Check the current address without refreshing the managed user.
                $state = $em->createQueryBuilder()
                    ->select('account.email, account.active')
                    ->from($this->userClass, 'account')
                    ->where('account.id = :id')
                    ->setParameter('id', $user->getId())
                    ->getQuery()
                    ->setLockMode(LockMode::PESSIMISTIC_WRITE)
                    ->getOneOrNullResult(Query::HYDRATE_ARRAY);
                if ($state === null || !$state['active']) {
                    throw new OAuthAccountException();
                }
                if ($state['email'] === $user->getEmail() && $identity->matchesAuthoritativeEmail($state['email'])) {
                    $user->setEmailConfirmed(true);
                }

                $em->persist($link);
            });
        } catch (Throwable $exception) {
            $user->setEmailConfirmed($wasConfirmed);
            throw $exception;
        }
    }

    public function removeLink(OAuthUserInterface $user, int $id): bool
    {
        if (!$user instanceof $this->userClass || $user->getId() === null) {
            return false;
        }

        $em = $this->getEntityManager();

        return $em->getConnection()->transactional(function () use ($em, $user, $id): bool {
            // Lock and read the current state without refreshing the managed user.
            $state = $em->createQueryBuilder()
                ->select('account.password, account.active')
                ->from($this->userClass, 'account')
                ->where('account.id = :id')
                ->setParameter('id', $user->getId())
                ->getQuery()
                ->setLockMode(LockMode::PESSIMISTIC_WRITE)
                ->getOneOrNullResult(Query::HYDRATE_ARRAY);
            if ($state === null || !$state['active']) {
                return false;
            }

            $link = $em->getRepository($this->linkClass)->findOneBy(['id' => $id, 'user' => $user]);
            if ($link === null || !in_array($link->getService(), $this->providers->names(), true)) {
                return false;
            }

            if ($state['password'] === null) {
                $remaining = (int) $em->createQueryBuilder()
                    ->select('COUNT(link.id)')
                    ->from($this->linkClass, 'link')
                    ->where('link.user = :user')
                    ->andWhere('link.id <> :id')
                    ->andWhere('link.service IN (:services)')
                    ->setParameter('user', $user)
                    ->setParameter('id', $id)
                    ->setParameter('services', $this->providers->names())
                    ->getQuery()
                    ->getSingleScalarResult();
                if ($remaining === 0) {
                    return false;
                }
            }

            $em->remove($link);
            $em->flush();

            return true;
        });
    }

    private function getEntityManager(): EntityManagerInterface
    {
        $em = $this->registry->getManagerForClass($this->linkClass);
        if (!$em instanceof EntityManagerInterface) {
            throw new LogicException('The OAuth binding class must be managed by Doctrine ORM.');
        }

        return $em;
    }
}
