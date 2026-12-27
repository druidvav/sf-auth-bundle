<?php

namespace Druidvav\AuthBundle\Tests;

use Closure;
use DateTime;
use Druidvav\AuthBundle\Command\DeleteDueAccountsCommand;
use Druidvav\AuthBundle\Contract\AccountDeletionRepositoryInterface;
use Druidvav\AuthBundle\Contract\AuthUserInterface;
use Druidvav\AuthBundle\Contract\DeletableUserInterface;
use Druidvav\AuthBundle\Deletion\AccountDeletion;
use Druidvav\AuthBundle\Email\AccountEmailFactory;
use Druidvav\AuthBundle\Email\AccountLinkSigner;
use Druidvav\AuthBundle\Email\AuthMailer;
use Druidvav\AuthBundle\Email\EmailContext;
use Druidvav\DvEmailBundle\Message\Message;
use LogicException;
use Psr\Log\LoggerInterface;
use Psr\Log\NullLogger;
use RuntimeException;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\ArrayInput;
use Symfony\Component\Console\Output\BufferedOutput;
use Symfony\Component\Console\Output\OutputInterface;
use Symfony\Component\DependencyInjection\ServiceLocator;
use Symfony\Component\PropertyAccess\PropertyAccess;

require __DIR__ . '/bootstrap.php';

$user = new class extends TestUser implements DeletableUserInterface {
    private ?DateTime $awaitsDeletionAt = null;

    public function getAwaitsDeletionAt(): ?DateTime
    {
        return $this->awaitsDeletionAt;
    }

    public function setAwaitsDeletionAt(?DateTime $awaitsDeletionAt): self
    {
        $this->awaitsDeletionAt = $awaitsDeletionAt;

        return $this;
    }
};

$repository = new class implements AccountDeletionRepositoryInterface {
    public array $saved = [];
    public int $cleanups = 0;
    public bool $failSave = false;

    public function findById(int $id): ?AuthUserInterface
    {
        return null;
    }

    public function findByEmail(string $email): ?AuthUserInterface
    {
        return null;
    }

    public function saveDeletion(DeletableUserInterface $user): void
    {
        if ($this->failSave) {
            throw new RuntimeException('Simulated save failure.');
        }

        $this->saved[] = $user->getAwaitsDeletionAt();
    }

    public function deleteDueAccounts(LoggerInterface $logger): void
    {
        $this->cleanups++;
        $logger->info('Checked due accounts.');
    }
};

$message = new class (static fn () => $repository->saved) extends Message {
    public int $sends = 0;

    public function __construct(private Closure $savedDeletionDates)
    {
        parent::__construct();
    }

    public function send(string $alias = 'default'): Message
    {
        check(($this->savedDeletionDates)() === [$this->getValue('user')->getAwaitsDeletionAt()], 'Deletion was not saved before sending.');
        $this->sends++;

        return $this;
    }
};

$emailContext = new EmailContext('Example', 'example.com', 'support@example.com');
$factory = new AccountEmailFactory($emailContext);
$factory->setDvEmailLocator(new ServiceLocator(['default' => static fn () => $message]));
$mailer = new AuthMailer($factory, new AccountLinkSigner(PropertyAccess::createPropertyAccessor(), 'isolated-deletion-test'));
$logger = new NullLogger();

$disabled = new AccountDeletion(false, $repository, $mailer);
check(!$disabled->isEnabled(), 'Account deletion is enabled.');
expectException(LogicException::class, fn () => $disabled->schedule($user), 'Disabled deletion accepted scheduling.');
expectException(LogicException::class, fn () => $disabled->cancel($user), 'Disabled deletion accepted cancellation.');
$disabled->deleteDueAccounts($logger);
check($repository->saved === [] && $repository->cleanups === 0 && $message->sends === 0, 'Disabled deletion caused a side effect.');

$deletion = new AccountDeletion(true, $repository, $mailer);
check($deletion->isEnabled(), 'Account deletion is disabled.');
$deletion->cancel($user);
check($repository->saved === [], 'Cancelling an unscheduled deletion saved it.');

$earliest = new DateTime('+1 week');
$deletion->schedule($user);
$scheduled = $user->getAwaitsDeletionAt();
check($scheduled !== null && $scheduled >= $earliest && $scheduled <= new DateTime('+1 week'), 'Deletion was not scheduled for one week later.');
check($message->getTemplate() === 'user-remove/en', 'Incorrect deletion template or locale.');
check($message->getTo() === $user->getEmail() && $message->getValue('user') === $user, 'Incorrect deletion recipient.');
check($message->sends === 1, 'Scheduling did not send a notification.');
check($message->getValue('email_context') === $emailContext, 'Deletion email context was omitted.');

$deletion->schedule($user);
check($user->getAwaitsDeletionAt() === $scheduled && $repository->saved === [$scheduled] && $message->sends === 1, 'Repeated scheduling changed the deletion or resent the notification.');

$deletion->cancel($user);
$deletion->cancel($user);
check($user->getAwaitsDeletionAt() === null && $repository->saved === [$scheduled, null] && $message->sends === 1, 'Cancellation did not clear the deletion exactly once.');

$repository->failSave = true;
expectException(RuntimeException::class, fn () => $deletion->schedule($user), 'Scheduling did not propagate a failed save.');
check($message->sends === 1 && $user->getAwaitsDeletionAt() === null, 'Failed scheduling sent a message or left the user queued for deletion.');

$output = new BufferedOutput(OutputInterface::VERBOSITY_VERY_VERBOSE);
$command = new DeleteDueAccountsCommand($deletion);
check($command->getName() === 'dv-auth:delete-due-accounts', 'Incorrect command name.');
check($command->run(new ArrayInput([]), $output) === Command::SUCCESS, 'Cleanup command failed.');
check($repository->cleanups === 1 && str_contains($output->fetch(), 'Checked due accounts.'), 'Cleanup command did not forward the console logger.');

echo "Account deletion checks passed.\n";
