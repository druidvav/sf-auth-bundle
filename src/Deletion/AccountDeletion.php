<?php

namespace Druidvav\AuthBundle\Deletion;

use DateTime;
use Druidvav\AuthBundle\Contract\AccountDeletionRepositoryInterface;
use Druidvav\AuthBundle\Contract\DeletableUserInterface;
use Druidvav\AuthBundle\Email\AuthMailer;
use LogicException;
use Psr\Log\LoggerInterface;
use Throwable;

final readonly class AccountDeletion
{
    public function __construct(
        private bool $enabled,
        private ?AccountDeletionRepositoryInterface $repository,
        private ?AuthMailer $mailer,
    ) {}

    public function isEnabled(): bool
    {
        return $this->enabled;
    }

    public function schedule(DeletableUserInterface $user): void
    {
        $repository = $this->getRepository();
        if ($user->getAwaitsDeletionAt() !== null) {
            return;
        }

        $this->saveDeletion($repository, $user, new DateTime('+1 week'));
        $this->mailer?->accountDeletionScheduled($user)->send();
    }

    public function cancel(DeletableUserInterface $user): void
    {
        $repository = $this->getRepository();
        if ($user->getAwaitsDeletionAt() === null) {
            return;
        }

        $this->saveDeletion($repository, $user, null);
    }

    public function deleteDueAccounts(LoggerInterface $logger): void
    {
        if ($this->enabled) {
            $this->getRepository()->deleteDueAccounts($logger);
        }
    }

    private function saveDeletion(
        AccountDeletionRepositoryInterface $repository,
        DeletableUserInterface $user,
        ?DateTime $awaitsDeletionAt,
    ): void {
        $previous = $user->getAwaitsDeletionAt();
        $user->setAwaitsDeletionAt($awaitsDeletionAt);

        try {
            $repository->saveDeletion($user);
        } catch (Throwable $exception) {
            $user->setAwaitsDeletionAt($previous);

            throw $exception;
        }
    }

    private function getRepository(): AccountDeletionRepositoryInterface
    {
        if (!$this->enabled) {
            throw new LogicException('Account deletion is disabled.');
        }

        return $this->repository ?? throw new LogicException('The account deletion repository is not configured.');
    }
}
