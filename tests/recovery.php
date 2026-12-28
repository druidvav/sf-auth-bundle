<?php

namespace Druidvav\AuthBundle\Tests;

use Doctrine\ORM\EntityManager;
use Druidvav\AuthBundle\Contract\AccountRecoveryRepositoryInterface;
use Druidvav\AuthBundle\Contract\AuthUserInterface;
use Druidvav\AuthBundle\Email\AccountEmailFactory;
use Druidvav\AuthBundle\Email\AccountLinkSigner;
use Druidvav\AuthBundle\Email\AuthMailer;
use Druidvav\AuthBundle\Email\EmailContext;
use Druidvav\AuthBundle\Event\AccountRecoveryEvent;
use Druidvav\AuthBundle\Recovery\AccountRecovery;
use Druidvav\AuthBundle\Recovery\AccountRecoveryState;
use Druidvav\DvEmailBundle\Message\Message;
use Psr\Log\AbstractLogger;
use RuntimeException;
use Stringable;
use Symfony\Component\DependencyInjection\ServiceLocator;
use Symfony\Component\EventDispatcher\EventDispatcher;
use Symfony\Component\PasswordHasher\Hasher\UserPasswordHasherInterface;
use Symfony\Component\PropertyAccess\PropertyAccess;
use Symfony\Component\Security\Core\Exception\UserNotFoundException;
use Symfony\Component\Security\Core\Signature\Exception\InvalidSignatureException;
use Symfony\Component\Security\Core\User\PasswordAuthenticatedUserInterface;
use Symfony\Contracts\Translation\TranslatorInterface;
use Symfony\Contracts\Translation\TranslatorTrait;

require __DIR__ . '/bootstrap.php';

// The fake has no connection and does not call the parent constructor or transaction methods.
$entityManager = new class extends EntityManager {
    public bool $active = false;

    public function __construct() {}

    public function wrapInTransaction(callable $func): mixed
    {
        check(!$this->active, 'Recursive transaction.');
        $this->active = true;
        try {
            return $func($this);
        } finally {
            $this->active = false;
        }
    }
};

$user = new TestUser();
$repository = new class ($user, $entityManager) implements AccountRecoveryRepositoryInterface {
    public int $lookups = 0;
    public ?AccountRecoveryState $lockedState;

    public function __construct(private TestUser $user, private EntityManager $entityManager)
    {
        $this->copyUserState();
    }

    public function findById(int $id): ?AuthUserInterface
    {
        $this->lookups++;

        return $id === $this->user->getId() ? $this->user : null;
    }

    public function findByEmail(string $email): ?AuthUserInterface
    {
        return strcasecmp($email, $this->user->getEmail()) === 0 ? $this->user : null;
    }

    public function lockAccountRecoveryState(int $id): ?AccountRecoveryState
    {
        check($this->entityManager->active, 'Account state was loaded outside a transaction.');

        return $id === $this->user->getId() ? $this->lockedState : null;
    }

    public function copyUserState(): void
    {
        $this->lockedState = new AccountRecoveryState(
            $this->user->getEmail(),
            $this->user->getPassword(),
            $this->user->isEmailConfirmed(),
            $this->user->isLoginAllowed(),
        );
    }
};

$message = new class ($entityManager) extends Message {
    public array $sends = [];
    public ?RuntimeException $failure = null;

    public function __construct(private EntityManager $entityManager)
    {
        parent::__construct();
    }

    public function send(string $alias = 'default'): Message
    {
        check(!$this->entityManager->active, 'Email delivery ran inside an account transaction.');
        if ($this->failure !== null) {
            throw $this->failure;
        }

        $this->sends[] = $this->getTemplate();

        return $this;
    }
};

$factory = new AccountEmailFactory(new EmailContext('Example', 'example.com', 'support@example.com'));
$factory->setDvEmailLocator(new ServiceLocator(['default' => static fn () => $message]));
$signer = new AccountLinkSigner(PropertyAccess::createPropertyAccessor(), 'isolated-recovery-test');
$mailer = new AuthMailer($factory, $signer);
$passwordHasher = new class implements UserPasswordHasherInterface {
    public function hashPassword(PasswordAuthenticatedUserInterface $user, #[\SensitiveParameter] string $plainPassword): string
    {
        check($plainPassword === 'new-password', 'The hasher did not receive the submitted password.');

        return 'new-stored-password-hash';
    }

    public function isPasswordValid(PasswordAuthenticatedUserInterface $user, #[\SensitiveParameter] string $plainPassword): bool
    {
        throw new RuntimeException('Unexpected password check.');
    }

    public function needsRehash(PasswordAuthenticatedUserInterface $user): bool
    {
        throw new RuntimeException('Unexpected rehash check.');
    }
};
$logger = new class extends AbstractLogger {
    public array $exceptions = [];

    public function log($level, string|Stringable $message, array $context = []): void
    {
        $this->exceptions[] = $context['exception'] ?? null;
    }
};
$translator = new class implements TranslatorInterface {
    use TranslatorTrait;
};
$translator->setLocale('hy');

$dispatcher = new EventDispatcher();
$seen = [];
foreach ([
    AccountRecoveryEvent::RESTORE_REQUESTED => false,
    AccountRecoveryEvent::RESTORE_LINK_SENT => false,
    AccountRecoveryEvent::EMAIL_CONFIRMING => true,
    AccountRecoveryEvent::EMAIL_CONFIRMED => false,
    AccountRecoveryEvent::PASSWORD_CHANGED => true,
    AccountRecoveryEvent::PASSWORD_CHANGE_NOTICE_SENT => false,
    AccountRecoveryEvent::CONFIRMATION_RESENT => false,
] as $event => $transactional) {
    $dispatcher->addListener($event, static function (AccountRecoveryEvent $event, string $name) use (
        &$seen,
        $entityManager,
        $transactional,
        $user,
    ): void {
        check($event->user === $user, 'The event has an unexpected user.');
        check($transactional === $entityManager->active, 'The recovery event occurred in the wrong transaction phase.');
        $seen[] = $name;
    });
}

$recovery = new AccountRecovery($repository, $entityManager, $signer, $mailer, $passwordHasher, $dispatcher, $logger, $translator);
$id = (string) $user->getId();

$recovery->requestRestore('missing@example.com');
$user->loginAllowed = false;
$recovery->requestRestore($user->getEmail());
$user->loginAllowed = true;
$user->password = null;
$recovery->requestRestore($user->getEmail());
check($message->sends === [] && $seen === [], 'An ineligible account triggered a reset request.');

expectException(UserNotFoundException::class, fn () => $recovery->getRestoreUser('2147483648', ''), 'An invalid account ID was accepted.');
check($repository->lookups === 0, 'An invalid account ID was sent to the repository.');
$initialRestoreToken = $signer->restore($user)->token;
expectException(UserNotFoundException::class, fn () => $recovery->getRestoreUser($id, $initialRestoreToken), 'A passwordless user could reset without email confirmation.');

check($recovery->resendConfirmation($user), 'An unconfirmed user could not resend activation.');
check($message->sends === ['user-registration/hy'] && $seen === [AccountRecoveryEvent::CONFIRMATION_RESENT], 'Confirmation resend produced unexpected mail or events.');
$activationToken = $signer->activation($user)->token;
$repository->lockedState = new AccountRecoveryState('changed@example.com', null, false, true);
expectException(InvalidSignatureException::class, fn () => $recovery->activate($id, $activationToken), 'Activation accepted a stale email address.');
check(!$user->isEmailConfirmed(), 'Activation changed a user after invalidating the link.');

$repository->copyUserState();
$recovery->activate($id, $activationToken);
check($user->isEmailConfirmed(), 'Activation failed to confirm the email address.');
check(array_slice($seen, -2) === [AccountRecoveryEvent::EMAIL_CONFIRMING, AccountRecoveryEvent::EMAIL_CONFIRMED], 'Activation events ran out of order.');
$repository->copyUserState();
expectException(InvalidSignatureException::class, fn () => $recovery->activate($id, $activationToken), 'An activation link was replayed.');
check(!$recovery->resendConfirmation($user), 'A confirmed user resent activation.');

$translator->setLocale('ru');
$recovery->requestRestore(strtoupper($user->getEmail()));
check($message->sends === ['user-registration/hy', 'user-restore/ru'], 'The restore email was not delivered in the requested locale.');
check(array_slice($seen, -2) === [AccountRecoveryEvent::RESTORE_REQUESTED, AccountRecoveryEvent::RESTORE_LINK_SENT], 'Restore request events ran out of order.');

$message->failure = new RuntimeException('Simulated delivery failure.');
$recovery->requestRestore($user->getEmail());
check($logger->exceptions === [$message->failure], 'Restore delivery failure was not logged.');
check(end($seen) === AccountRecoveryEvent::RESTORE_REQUESTED, 'A failed restore email was marked as sent.');
$message->failure = null;

check($recovery->getRestoreUser($id, $initialRestoreToken) === $user, 'A confirmed passwordless user could not reset.');
$repository->lockedState = new AccountRecoveryState($user->getEmail(), null, true, false);
expectException(UserNotFoundException::class, fn () => $recovery->restorePassword($user, $initialRestoreToken, 'new-password'), 'The reset ignored a concurrent block.');
$repository->lockedState = new AccountRecoveryState($user->getEmail(), null, false, true);
expectException(UserNotFoundException::class, fn () => $recovery->restorePassword($user, $initialRestoreToken, 'new-password'), 'The reset ignored concurrent email unconfirmation.');
$repository->lockedState = new AccountRecoveryState($user->getEmail(), 'other-password-hash', true, true);
expectException(InvalidSignatureException::class, fn () => $recovery->restorePassword($user, $initialRestoreToken, 'new-password'), 'The reset ignored a concurrent password change.');
$repository->lockedState = new AccountRecoveryState('changed@example.com', null, true, true);
expectException(InvalidSignatureException::class, fn () => $recovery->restorePassword($user, $initialRestoreToken, 'new-password'), 'The reset ignored a concurrent email change.');
check($user->getPassword() === null && count($message->sends) === 2, 'A rejected reset changed the password or sent a notice.');

$repository->copyUserState();
$translator->setLocale('hy');
$recovery->restorePassword($user, $initialRestoreToken, 'new-password');
check($user->getPassword() === 'new-stored-password-hash', 'The reset did not save the new password hash.');
check($message->sends === ['user-registration/hy', 'user-restore/ru', 'user-reset/hy'], 'The reset did not send its notification.');
check(array_slice($seen, -2) === [AccountRecoveryEvent::PASSWORD_CHANGED, AccountRecoveryEvent::PASSWORD_CHANGE_NOTICE_SENT], 'Password change events ran out of order.');

$repository->copyUserState();
expectException(InvalidSignatureException::class, fn () => $recovery->getRestoreUser($id, $initialRestoreToken), 'A used password reset link could still open the form.');
expectException(InvalidSignatureException::class, fn () => $recovery->restorePassword($user, $initialRestoreToken, 'new-password'), 'A password reset link was replayed.');
check(count($message->sends) === 3, 'A replayed reset sent a notice.');

echo "Account recovery checks passed.\n";
