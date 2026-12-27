<?php

namespace Druidvav\AuthBundle\Contract;

use Psr\Log\LoggerInterface;

interface AccountDeletionRepositoryInterface extends AuthUserRepositoryInterface
{
    public function saveDeletion(DeletableUserInterface $user): void;

    public function deleteDueAccounts(LoggerInterface $logger): void;
}
