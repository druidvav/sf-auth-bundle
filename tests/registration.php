<?php

namespace Druidvav\AuthBundle\Tests;

use Doctrine\DBAL\Driver\AbstractException;
use Doctrine\DBAL\Exception\UniqueConstraintViolationException;
use Doctrine\ORM\EntityManager;
use Druidvav\AuthBundle\Contract\AuthUserRepositoryInterface;
use Druidvav\AuthBundle\Contract\LocaleAwareUserInterface;
use Druidvav\AuthBundle\Contract\RegistrationUserInterface;
use Druidvav\AuthBundle\Email\AccountEmailFactory;
use Druidvav\AuthBundle\Email\AccountLinkSigner;
use Druidvav\AuthBundle\Email\AuthMailer;
use Druidvav\AuthBundle\Email\EmailContext;
use Druidvav\AuthBundle\Event\UserRegistrationEvent;
use Druidvav\AuthBundle\Registration\RegistrationResult;
use Druidvav\AuthBundle\Registration\RegistrationService;
use Druidvav\AuthBundle\Security\ProgrammaticLogin;
use Druidvav\AuthBundle\Security\UserChecker;
use Druidvav\DvEmailBundle\Message\Message;
use Exception;
use Psr\Log\AbstractLogger;
use RuntimeException;
use Stringable;
use Symfony\Component\DependencyInjection\ServiceLocator;
use Symfony\Component\EventDispatcher\EventDispatcher;
use Symfony\Component\PasswordHasher\Hasher\UserPasswordHasherInterface;
use Symfony\Component\PropertyAccess\PropertyAccess;
use Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorage;
use Symfony\Component\Security\Core\User\PasswordAuthenticatedUserInterface;
use Symfony\Component\Security\Core\User\UserInterface;
use Symfony\Component\Security\Http\RememberMe\RememberMeDetails;
use Symfony\Component\Security\Http\RememberMe\RememberMeHandlerInterface;
use Symfony\Component\Translation\Translator;

require __DIR__ . '/bootstrap.php';

class RegistrationTestUser extends TestUser implements RegistrationUserInterface
{
    public ?int $id = null;
    public string $email = '  ACCOUNT@Example.com  ';
    public ?string $password = null;
    public string $fullName = 'Example Person';

    public function getFullName(): string
    {
        return $this->fullName;
    }

    public function setFullName(string $fullName): self
    {
        $this->fullName = $fullName;

        return $this;
    }
}

final class LocaleAwareRegistrationTestUser extends RegistrationTestUser implements LocaleAwareUserInterface
{
    private string $locale = 'en';

    public function getLocale(): string
    {
        return $this->locale;
    }

    public function setLocale(string $locale): self
    {
        $this->locale = $locale;

        return $this;
    }
}

// This fake models the callback/flush/commit order without creating a connection.
$entityManager = new class extends EntityManager {
    public bool $active = false;
    public ?TestUser $pending = null;
    public ?Exception $failure = null;
    public array $steps = [];

    public function __construct() {}

    public function wrapInTransaction(callable $func): mixed
    {
        check(!$this->active, 'Nested transaction.');
        $this->active = true;
        $this->steps[] = 'begin';
        try {
            $result = $func($this);
            $this->flush();
            $this->steps[] = 'commit';

            return $result;
        } catch (Exception $exception) {
            $this->steps[] = 'rollback';
            throw $exception;
        } finally {
            $this->active = false;
            $this->pending = null;
        }
    }

    public function persist(object $object): void
    {
        check($this->active && $object instanceof RegistrationUserInterface && $object instanceof TestUser, 'Account was not persisted in the transaction.');
        check($object->getLocale() === ($object instanceof LocaleAwareUserInterface ? 'hy' : 'en'), 'Registration changed a fixed locale or persisted before setting the mutable locale.');
        $this->pending = $object;
        $this->steps[] = 'persist';
    }

    public function flush(): void
    {
        check($this->active && $this->pending !== null, 'Account was flushed outside the transaction.');
        check($this->pending->getFullName() === 'Changed by subscriber', 'Account was flushed before registration listeners.');
        $this->steps[] = 'flush';
        if ($this->failure !== null) {
            throw $this->failure;
        }
        $this->pending->id = 42;
    }
};

$repository = new class implements AuthUserRepositoryInterface {
    public ?TestUser $existing = null;
    public array $emails = [];

    public function findById(int $id): ?TestUser
    {
        return null;
    }

    public function findByEmail(string $email): ?TestUser
    {
        $this->emails[] = $email;

        return $this->existing;
    }
};

$passwordHasher = new class implements UserPasswordHasherInterface {
    public function hashPassword(PasswordAuthenticatedUserInterface $user, #[\SensitiveParameter] string $plainPassword): string
    {
        check($plainPassword === 'submitted password', 'Hasher missed the submitted password.');
        check($user instanceof RegistrationUserInterface && $user->getEmail() === 'account@example.com', 'The email was not normalized before hashing.');

        return 'stored-hash';
    }

    public function isPasswordValid(PasswordAuthenticatedUserInterface $user, #[\SensitiveParameter] string $plainPassword): bool
    {
        throw new RuntimeException('Unexpected password check.');
    }

    public function needsRehash(PasswordAuthenticatedUserInterface $user): bool
    {
        throw new RuntimeException('Unexpected password rehash check.');
    }
};

$tokenStorage = new TokenStorage();
$rememberMe = new class implements RememberMeHandlerInterface {
    public function createRememberMeCookie(UserInterface $user): void
    {
        throw new RuntimeException('Unexpected remember-me cookie.');
    }

    public function consumeRememberMeCookie(RememberMeDetails $rememberMeDetails): UserInterface
    {
        throw new RuntimeException('Unexpected remember-me cookie access.');
    }

    public function clearRememberMeCookie(): void
    {
        throw new RuntimeException('Unexpected remember-me cookie clearing.');
    }
};
$login = new ProgrammaticLogin($tokenStorage, $rememberMe, new UserChecker(), 'public');
$dispatcher = new EventDispatcher();
$dispatcher->addListener(UserRegistrationEvent::class, static function (UserRegistrationEvent $event) use ($entityManager): void {
    check($entityManager->active && $entityManager->pending === $event->user, 'Registration event ran outside the persistence transaction.');
    check($event->user->getId() === null && $event->user->getPassword() === 'stored-hash', 'Registration event ran after flush or before hashing.');
    $event->user->setFullName('Changed by subscriber');
    $entityManager->steps[] = 'event';
});
$message = new class ($entityManager, $tokenStorage) extends Message {
    public ?RuntimeException $failure = null;

    public function __construct(private EntityManager $entityManager, private TokenStorage $tokenStorage)
    {
        parent::__construct();
    }

    public function send(string $alias = 'default'): Message
    {
        check(!$this->entityManager->active && end($this->entityManager->steps) === 'commit', 'Registration email was sent before the account committed.');
        check($this->tokenStorage->getToken() === null, 'Login started before sending the registration email.');
        check($this->getLocale() === 'hy', 'Registration email did not use the translator locale.');
        $this->entityManager->steps[] = 'mail';
        if ($this->failure !== null) {
            throw $this->failure;
        }

        return $this;
    }
};
$factory = new AccountEmailFactory(new EmailContext('Example', 'example.com', 'support@example.com'));
$factory->setDvEmailLocator(new ServiceLocator(['default' => static fn () => $message]));
$mailer = new AuthMailer($factory, new AccountLinkSigner(PropertyAccess::createPropertyAccessor(), 'isolated-registration-test'));
$logger = new class extends AbstractLogger {
    public array $exceptions = [];

    public function log($level, string|Stringable $message, array $context = []): void
    {
        $this->exceptions[] = $context['exception'] ?? null;
    }
};
$service = new RegistrationService($repository, $entityManager, $passwordHasher, $dispatcher, $mailer, $login, new Translator('hy'), $logger);

$user = new RegistrationTestUser();
check($service->register($user, '') === RegistrationResult::Failed, 'An empty password was accepted.');
check($repository->emails === [] && $entityManager->steps === [], 'An empty password reached storage.');

$repository->existing = new TestUser();
check($service->register($user, 'submitted password') === RegistrationResult::DuplicateEmail, 'Existing email was not rejected.');
check($repository->emails === ['account@example.com'] && $entityManager->steps === [], 'Duplicate lookup used an unnormalized email or reached persistence.');
$repository->existing = null;

$entityManager->failure = new UniqueConstraintViolationException(new class ('duplicate', '23505') extends AbstractException {}, null);
check($service->register(new RegistrationTestUser(), 'submitted password') === RegistrationResult::DuplicateEmail, 'Concurrent email conflict did not return duplicate.');
check($entityManager->steps === ['begin', 'persist', 'event', 'flush', 'rollback'] && $tokenStorage->getToken() === null, 'Concurrent conflict left registration side effects after rollback.');
$entityManager->steps = [];

$entityManager->failure = new RuntimeException('Persistence failed.');
check($service->register(new RegistrationTestUser(), 'submitted password') === RegistrationResult::Failed, 'Persistence error did not return failure.');
check($logger->exceptions === [$entityManager->failure] && end($entityManager->steps) === 'rollback', 'Persistence failure was not rolled back and logged.');
$entityManager->failure = null;
$entityManager->steps = [];

$message->failure = new RuntimeException('Mail failed.');
$user = new RegistrationTestUser();
check($service->register($user, 'submitted password') === RegistrationResult::MailFailed, 'Delivery failure did not return mail failure.');
check($user->getId() === 42 && $tokenStorage->getToken() === null, 'Delivery failure did not preserve the committed account without signing in.');
check(end($logger->exceptions) === $message->failure, 'Delivery failure was not logged.');
$message->failure = null;
$entityManager->steps = [];

$user = new RegistrationTestUser();
check($service->register($user, 'submitted password') === RegistrationResult::Success, 'Valid signup did not succeed.');
check($entityManager->steps === ['begin', 'persist', 'event', 'flush', 'commit', 'mail'], 'Signup changed persistence or mail ordering.');
check($tokenStorage->getToken()?->getUser() === $user, 'The newly registered account was not signed in.');
check($user->getLocale() === 'en', 'Registration changed the fixed account locale.');
$tokenStorage->setToken(null);
$entityManager->steps = [];

$user = new LocaleAwareRegistrationTestUser();
check($service->register($user, 'submitted password') === RegistrationResult::Success, 'Valid signup with a mutable locale did not succeed.');
check($user->getLocale() === 'hy', 'Registered account did not retain the translator locale.');
$tokenStorage->setToken(null);
$entityManager->steps = [];

$user = new RegistrationTestUser();
$user->loginAllowed = false;
check($service->register($user, 'submitted password') === RegistrationResult::Success, 'A persisted account that cannot log in reported signup failure.');
check($tokenStorage->getToken() === null, 'A disabled account was signed in.');

echo "Registration persistence, events, email and login checks passed.\n";
