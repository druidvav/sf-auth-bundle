<?php

namespace Druidvav\AuthBundle\Tests;

use Closure;
use Doctrine\DBAL\Connection;
use Doctrine\DBAL\Driver\AbstractException;
use Doctrine\DBAL\Exception\UniqueConstraintViolationException;
use Doctrine\ORM\EntityManager;
use Druidvav\AuthBundle\Account\AccountService;
use Druidvav\AuthBundle\Account\EmailAlreadyUsedException;
use Druidvav\AuthBundle\Account\EmailChangeDeliveryException;
use Druidvav\AuthBundle\Contract\AccountRecoveryRepositoryInterface;
use Druidvav\AuthBundle\Contract\AuthUserInterface;
use Druidvav\AuthBundle\Contract\RegistrationUserInterface;
use Druidvav\AuthBundle\Email\AccountEmailFactory;
use Druidvav\AuthBundle\Email\AccountLinkSigner;
use Druidvav\AuthBundle\Email\AuthMailer;
use Druidvav\AuthBundle\Email\EmailContext;
use Druidvav\AuthBundle\Event\AccountPasswordChangedEvent;
use Druidvav\AuthBundle\Event\AccountUpdatedEvent;
use Druidvav\AuthBundle\Recovery\AccountRecoveryState;
use Druidvav\DvEmailBundle\Message\Message;
use Psr\Log\NullLogger;
use RuntimeException;
use Symfony\Component\DependencyInjection\ServiceLocator;
use Symfony\Component\EventDispatcher\EventDispatcher;
use Symfony\Component\PasswordHasher\Hasher\UserPasswordHasherInterface;
use Symfony\Component\PropertyAccess\PropertyAccess;
use Symfony\Component\Security\Core\Exception\AccessDeniedException;
use Symfony\Component\Security\Core\Exception\BadCredentialsException;
use Symfony\Component\Security\Core\User\PasswordAuthenticatedUserInterface;
use Symfony\Component\Validator\Validation;
use Symfony\Contracts\Translation\TranslatorInterface;
use Symfony\Contracts\Translation\TranslatorTrait;

require __DIR__ . '/bootstrap.php';

// These fakes override the transaction methods and never construct or access a database driver.
$connection = new class extends Connection {
    public bool $active = false;

    public function __construct() {}

    public function transactional(Closure $func): mixed
    {
        check(!$this->active, 'Nested transaction.');
        $this->active = true;
        try {
            return $func($this);
        } finally {
            $this->active = false;
        }
    }
};
$entityManager = new class ($connection) extends EntityManager {
    public int $flushes = 0;
    public ?UniqueConstraintViolationException $flushFailure = null;

    public function __construct(private Connection $connection) {}

    public function getConnection(): Connection
    {
        return $this->connection;
    }

    public function wrapInTransaction(callable $func): mixed
    {
        return $this->connection->transactional(function () use ($func): mixed {
            $result = $func($this);
            $this->flush();

            return $result;
        });
    }

    public function flush(): void
    {
        check($this->connection->active, 'Account state was flushed outside a transaction.');
        if ($this->flushFailure !== null) {
            throw $this->flushFailure;
        }
        $this->flushes++;
    }
};
$user = new class extends TestUser implements RegistrationUserInterface {
    private string $fullName = '';

    public function getFullName(): string
    {
        return $this->fullName;
    }

    public function setFullName(string $fullName): self
    {
        $this->fullName = $fullName;

        return $this;
    }
};
$repository = new class ($user, $connection) implements AccountRecoveryRepositoryInterface {
    public ?AccountRecoveryState $state = null;
    public ?string $occupiedEmail = null;
    public int $locks = 0;

    public function __construct(private TestUser $user, private Connection $connection) {}

    public function findById(int $id): ?AuthUserInterface
    {
        return $id === $this->user->getId() ? $this->user : null;
    }

    public function findByEmail(string $email): ?AuthUserInterface
    {
        return $email === $this->occupiedEmail ? new TestUser() : null;
    }

    public function lockAccountRecoveryState(int $id): ?AccountRecoveryState
    {
        check($this->connection->active, 'Account state was locked outside a transaction.');
        $this->locks++;

        return $this->state ?? new AccountRecoveryState(
            $this->user->getEmail(),
            $this->user->getPassword(),
            $this->user->isEmailConfirmed(),
            $this->user->isLoginAllowed(),
        );
    }
};
$message = new class ($connection) extends Message {
    public array $sent = [];
    public bool $fail = false;

    public function __construct(private Connection $connection)
    {
        parent::__construct();
    }

    public function send(string $alias = 'default'): Message
    {
        check(!$this->connection->active, 'Email delivery was attempted inside a transaction.');
        if ($this->fail) {
            throw new RuntimeException('Simulated delivery failure.');
        }
        $this->sent[] = [$this->getTemplate(), $this->getTo(), $this->getValue('token')?->token];

        return $this;
    }
};
$passwordHasher = new class implements UserPasswordHasherInterface {
    public function hashPassword(PasswordAuthenticatedUserInterface $user, string $plainPassword): string
    {
        check($plainPassword === 'new-password', 'Unexpected new password.');

        return 'new-password-hash';
    }

    public function isPasswordValid(PasswordAuthenticatedUserInterface $user, string $plainPassword): bool
    {
        return $plainPassword === 'current-password';
    }

    public function needsRehash(PasswordAuthenticatedUserInterface $user): bool
    {
        return false;
    }
};
$translator = new class implements TranslatorInterface {
    use TranslatorTrait;
};
$translator->setLocale('ru');
$dispatcher = new EventDispatcher();
$events = [];
foreach ([AccountUpdatedEvent::class, AccountPasswordChangedEvent::class] as $eventClass) {
    $dispatcher->addListener($eventClass, static function (AccountUpdatedEvent|AccountPasswordChangedEvent $event) use ($connection, $user, &$events): void {
        check($connection->active && $event->user === $user, 'Unexpected account event transaction or user.');
        $events[] = [$event::class, $user->getEmail(), $user->getPassword()];
    });
}
$signer = new AccountLinkSigner(PropertyAccess::createPropertyAccessor(), 'isolated-account-test');
$factory = new AccountEmailFactory(new EmailContext('Example', 'example.test', 'support@example.test'));
$factory->setDvEmailLocator(new ServiceLocator(['default' => static fn () => $message]));
$account = new AccountService(
    $repository, $entityManager, $signer, new AuthMailer($factory, $signer), $passwordHasher, $dispatcher,
    new NullLogger(), $translator, Validation::createValidator(),
);

$id = $user->getId();
$oldEmail = $user->getEmail();
$targetEmail = 'new+profile@example.com';
$user->setFullName('Updated profile name');
expectException(BadCredentialsException::class, fn () => $account->update($user, $targetEmail, 'wrong-password', true), 'Incorrect current password accepted.');
check($entityManager->flushes === 0 && $events === [] && $message->sent === [], 'A rejected profile request caused side effects.');

$repository->occupiedEmail = $targetEmail;
expectException(EmailAlreadyUsedException::class, fn () => $account->update($user, $targetEmail, 'current-password', true), 'Occupied email accepted.');
check($entityManager->flushes === 0 && $message->sent === [], 'A duplicate email request caused side effects.');
$repository->occupiedEmail = null;

check(!$account->update($user, strtoupper($oldEmail), '', false), 'Saving profile fields requested an email change.');
check($entityManager->flushes === 1 && $events === [[AccountUpdatedEvent::class, $oldEmail, $user->getPassword()]], 'The profile update did not flush and dispatch once.');
check($account->update($user, ' ' . strtoupper($targetEmail) . ' ', 'current-password', false), 'The email change request was rejected.');
[$template, $recipient, $token] = $message->sent[0];
check($template === 'user-email-change-requested/ru' && $recipient === $targetEmail && $user->getEmail() === $oldEmail, 'The pending email was sent to the wrong recipient or changed the login.');

$lockCount = $repository->locks;
check($account->canConfirmEmail($id, $targetEmail, $token), 'A valid email change link was rejected.');
check($lockCount === $repository->locks && $user->getEmail() === $oldEmail, 'The confirmation preview locked or modified the account.');
check(!$account->canConfirmEmail($id, 'someone@example.com', $token), 'A modified confirmation address was accepted.');

$repository->state = new AccountRecoveryState($oldEmail, $user->getPassword(), false, false);
check(!$account->confirmEmail($id, $targetEmail, $token), 'Confirmation ignored a concurrent account block.');
$repository->state = new AccountRecoveryState($oldEmail, 'concurrent-password-hash', false, true);
check(!$account->confirmEmail($id, $targetEmail, $token), 'Confirmation ignored a concurrent password change.');
$repository->state = null;
$repository->occupiedEmail = $targetEmail;
check(!$account->confirmEmail($id, $targetEmail, $token), 'Confirmation ignored a concurrently occupied email address.');
$repository->occupiedEmail = null;
check(count($message->sent) === 1 && $user->getEmail() === $oldEmail, 'A rejected confirmation changed login or sent a notice.');

$driverError = new class ('Simulated email uniqueness violation.', '23505') extends AbstractException {};
$entityManager->flushFailure = new UniqueConstraintViolationException($driverError, null);
check(!$account->confirmEmail($id, $targetEmail, $token), 'Confirmation accepted an email that became occupied during flush.');
check($user->getEmail() === $oldEmail && !$user->isEmailConfirmed() && count($message->sent) === 1, 'A rolled-back change left stale credentials on the user or sent a notice.');
$entityManager->flushFailure = null;

check($account->confirmEmail($id, $targetEmail, $token), 'The email confirmation did not succeed.');
check($user->getEmail() === $targetEmail && $user->isEmailConfirmed(), 'The confirmed address was not saved as confirmed.');
check(array_slice($message->sent[1], 0, 2) === ['user-email-changed-old/en', $oldEmail], 'The former address did not receive a notice.');
check(!$account->confirmEmail($id, $targetEmail, $token), 'The same link was accepted twice.');

expectException(BadCredentialsException::class, fn () => $account->changePassword($user, 'wrong-password', 'new-password'), 'Password change accepted an incorrect current password.');
$account->changePassword($user, 'current-password', 'new-password');
check(end($events) === [AccountPasswordChangedEvent::class, $targetEmail, 'new-password-hash'], 'The password change event did not carry the updated user.');
check(array_slice(end($message->sent), 0, 2) === ['user-reset/ru', $targetEmail], 'The password-change notice was not sent.');

$user->password = null;
$nextEmail = 'next@example.com';
expectException(AccessDeniedException::class, fn () => $account->update($user, $nextEmail, '', false), 'Remembered login could change the passwordless account email.');
expectException(AccessDeniedException::class, fn () => $account->changePassword($user, '', 'new-password'), 'A passwordless account changed password without proving a current password.');
check($account->update($user, $nextEmail, '', true), 'Fully authenticated passwordless account could not request a new email.');

$message->fail = true;
$flushes = $entityManager->flushes;
expectException(EmailChangeDeliveryException::class, fn () => $account->update($user, 'failed@example.com', '', true), 'Mail failure was reported as success.');
check($entityManager->flushes === $flushes + 1 && $user->getEmail() === $targetEmail, 'Delivery failure rolled back the profile or changed login.');

$withoutEmail = new AccountService(
    $repository, $entityManager, null, null, $passwordHasher, $dispatcher,
    new NullLogger(), $translator, Validation::createValidator(),
);
$flushes = $entityManager->flushes;
$lockCount = $repository->locks;
expectException(
    AccessDeniedException::class,
    fn () => $withoutEmail->update($user, $nextEmail, '', true),
    'The account service accepted an email change with mail disabled.',
);
$pendingLink = $signer->emailChange($user, $nextEmail);
check(!$withoutEmail->canConfirmEmail($id, $nextEmail, $pendingLink->token)
    && !$withoutEmail->confirmEmail($id, $nextEmail, $pendingLink->token),
    'A pending email change could be confirmed with mail disabled.',
);
check($entityManager->flushes === $flushes && $repository->locks === $lockCount
    && $user->getEmail() === $targetEmail, 'A disabled email change attempted to write the account.');

check(!$withoutEmail->update($user, $targetEmail, '', false), 'A profile update requested mail with mail disabled.');
check($entityManager->flushes === $flushes + 1 && end($events)[0] === AccountUpdatedEvent::class, 'The profile update did not persist with mail disabled.');

$user->password = 'stored-password-hash';
$withoutEmail->changePassword($user, 'current-password', 'new-password');
check($user->getPassword() === 'new-password-hash' && end($events)[0] === AccountPasswordChangedEvent::class, 'Password changes did not work with mail disabled.');

echo "Account changes, email confirmation and password checks passed.\n";
