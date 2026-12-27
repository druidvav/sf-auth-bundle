<?php

namespace Druidvav\AuthBundle\Command;

use Druidvav\AuthBundle\Deletion\AccountDeletion;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Logger\ConsoleLogger;
use Symfony\Component\Console\Output\OutputInterface;

#[AsCommand(name: 'dv-auth:delete-due-accounts', description: 'Delete accounts whose scheduled deletion date has passed')]
final class DeleteDueAccountsCommand extends Command
{
    public function __construct(private readonly AccountDeletion $accountDeletion)
    {
        parent::__construct();
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $this->accountDeletion->deleteDueAccounts(new ConsoleLogger($output));

        return self::SUCCESS;
    }
}
