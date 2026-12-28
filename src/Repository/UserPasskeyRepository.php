<?php

namespace Druidvav\AuthBundle\Repository;

use DateTimeImmutable;
use Doctrine\DBAL\Types\Types;
use Doctrine\ORM\EntityManagerInterface;
use Doctrine\ORM\Query;
use Doctrine\Persistence\ManagerRegistry;
use Druidvav\AuthBundle\Contract\AccountRecoveryRepositoryInterface;
use Druidvav\AuthBundle\Contract\AuthUserInterface;
use Druidvav\AuthBundle\Entity\AbstractUserPasskey;
use LogicException;

class UserPasskeyRepository
{
    /**
     * @param class-string<AuthUserInterface> $userClass
     * @param class-string<AbstractUserPasskey> $passkeyClass
     */
    public function __construct(
        private readonly ManagerRegistry $registry,
        private readonly string $userClass,
        private readonly string $passkeyClass,
        private readonly AccountRecoveryRepositoryInterface $accounts,
    ) {
    }

    /** @return list<AbstractUserPasskey> */
    public function findByUser(AuthUserInterface $user): array
    {
        if (!$user instanceof $this->userClass || $user->getId() === null) {
            return [];
        }

        return $this->getEntityManager()->getRepository($this->passkeyClass)->findBy(
            ['user' => $user],
            ['id' => 'ASC'],
        );
    }

    public function findForUser(AuthUserInterface $user, int $id): ?AbstractUserPasskey
    {
        return $this->getEntityManager()->getRepository($this->passkeyClass)->findOneBy(
            ['id' => $id, 'user' => $user],
        );
    }

    public function userHandle(AuthUserInterface $user): ?string
    {
        $result = $this->getEntityManager()->createQueryBuilder()
            ->select('passkey.userHandle')
            ->from($this->passkeyClass, 'passkey')
            ->where('passkey.user = :user')
            ->setParameter('user', $user)
            ->orderBy('passkey.id', 'ASC')
            ->setMaxResults(1)
            ->getQuery()
            ->getOneOrNullResult(Query::HYDRATE_ARRAY);

        return $result['userHandle'] ?? null;
    }

    public function isNewAccount(AuthUserInterface $user): bool
    {
        return $this->getEntityManager()->getUnitOfWork()->isScheduledForInsert($user);
    }

    public function credentialExists(string $credentialId): bool
    {
        return $this->credentialIdentity($credentialId) !== null;
    }

    public function hasOtherPasskey(AuthUserInterface $user, int $id): bool
    {
        return $this->getEntityManager()->createQueryBuilder()
            ->select('passkey.id')
            ->from($this->passkeyClass, 'passkey')
            ->where('passkey.user = :user')
            ->andWhere('passkey.id <> :id')
            ->setParameter('user', $user)
            ->setParameter('id', $id)
            ->setMaxResults(1)
            ->getQuery()
            ->getOneOrNullResult(Query::HYDRATE_ARRAY) !== null;
    }

    public function create(
        AuthUserInterface $user,
        string $credentialId,
        string $userHandle,
        array $credentialSource,
        string $name,
    ): AbstractUserPasskey {
        $passkey = (new ($this->passkeyClass)($credentialId, $userHandle, $credentialSource, $name))->setUser($user);
        $this->getEntityManager()->persist($passkey);

        return $passkey;
    }

    public function remove(AbstractUserPasskey $passkey): void
    {
        $this->getEntityManager()->remove($passkey);
    }

    /**
     * @template T
     * @param callable(AuthUserInterface): T $operation
     * @return T|null
     */
    public function withAccount(AuthUserInterface $user, callable $operation): mixed
    {
        if (!$user instanceof $this->userClass || $user->getId() === null || !$user->isLoginAllowed()) {
            return null;
        }

        $em = $this->getEntityManager();

        return $em->wrapInTransaction(function () use ($user, $operation): mixed {
            $state = $this->accounts->lockAccountRecoveryState($user->getId());
            if (
                $state === null
                || !$state->loginAllowed
                || $state->email !== $user->getEmail()
                || $state->password !== $user->getPassword()
            ) {
                return null;
            }

            return $operation($user);
        });
    }

    /** @param callable(array, string): array $authenticate */
    public function withCredential(string $credentialId, callable $authenticate): ?AuthUserInterface
    {
        $em = $this->getEntityManager();

        return $em->getConnection()->transactional(function () use ($em, $credentialId, $authenticate): ?AuthUserInterface {
            $identity = $this->credentialIdentity($credentialId);
            if ($identity === null) {
                return null;
            }

            // Use the same account lock as add, rename, remove and password changes.
            $state = $this->accounts->lockAccountRecoveryState($identity['userId']);
            if ($state === null || !$state->loginAllowed) {
                return null;
            }

            $account = $this->accounts->findById($identity['userId']);
            if (
                $account === null
                || $state->email !== $account->getEmail()
                || $state->password !== $account->getPassword()
                || !$account->isLoginAllowed()
            ) {
                return null;
            }

            $passkey = $em->createQueryBuilder()
                ->select('passkey.credentialSource, passkey.userHandle')
                ->from($this->passkeyClass, 'passkey')
                ->where('passkey.id = :id')
                ->andWhere('passkey.user = :user')
                ->setParameter('id', $identity['id'])
                ->setParameter('user', $account)
                ->getQuery()
                ->getOneOrNullResult(Query::HYDRATE_ARRAY);
            if ($passkey === null) {
                return null;
            }

            $source = $authenticate($passkey['credentialSource'], $passkey['userHandle']);
            $em->createQueryBuilder()
                ->update($this->passkeyClass, 'passkey')
                ->set('passkey.credentialSource', ':source')
                ->set('passkey.lastUsedTime', ':used')
                ->where('passkey.id = :id')
                ->setParameter('source', $source, Types::JSON)
                ->setParameter('used', new DateTimeImmutable(), Types::DATETIME_IMMUTABLE)
                ->setParameter('id', $identity['id'])
                ->getQuery()
                ->execute();

            return $account;
        });
    }

    /** @return array{id: int, userId: int}|null */
    private function credentialIdentity(string $credentialId): ?array
    {
        $result = $this->getEntityManager()->createQueryBuilder()
            ->select('passkey.id, IDENTITY(passkey.user) AS userId')
            ->from($this->passkeyClass, 'passkey')
            ->where('passkey.credentialId = :credentialId')
            ->setParameter('credentialId', $credentialId)
            ->getQuery()
            ->getOneOrNullResult(Query::HYDRATE_ARRAY);

        return $result === null ? null : ['id' => (int) $result['id'], 'userId' => (int) $result['userId']];
    }

    private function getEntityManager(): EntityManagerInterface
    {
        $em = $this->registry->getManagerForClass($this->passkeyClass);
        if (!$em instanceof EntityManagerInterface || $em !== $this->registry->getManagerForClass($this->userClass)) {
            throw new LogicException('The user and passkey classes must be managed by the same Doctrine entity manager.');
        }

        return $em;
    }
}
