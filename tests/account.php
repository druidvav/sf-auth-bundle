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
use Druidvav\AuthBundle\Controller\AccountController;
use Druidvav\AuthBundle\Controller\RecoveryController;
use Druidvav\AuthBundle\Deletion\AccountDeletion;
use Druidvav\AuthBundle\Email\AccountEmailFactory;
use Druidvav\AuthBundle\Email\AccountLinkSigner;
use Druidvav\AuthBundle\Email\AuthMailer;
use Druidvav\AuthBundle\Email\EmailContext;
use Druidvav\AuthBundle\Event\AccountPasswordChangedEvent;
use Druidvav\AuthBundle\Event\AccountUpdatedEvent;
use Druidvav\AuthBundle\Form\AccountForm;
use Druidvav\AuthBundle\OAuth\OAuthProviders;
use Druidvav\AuthBundle\Recovery\AccountRecovery;
use Druidvav\AuthBundle\Recovery\AccountRecoveryState;
use Druidvav\AuthBundle\Recovery\RecoveryLimiter;
use Druidvav\DvEmailBundle\Message\Message;
use Psr\Log\NullLogger;
use ReflectionClass;
use RuntimeException;
use Symfony\Bundle\SecurityBundle\Security;
use Symfony\Bundle\SecurityBundle\Security\FirewallConfig;
use Symfony\Component\DependencyInjection\Container;
use Symfony\Component\DependencyInjection\ServiceLocator;
use Symfony\Component\EventDispatcher\EventDispatcher;
use Symfony\Component\Form\AbstractTypeExtension;
use Symfony\Component\Form\Extension\Core\Type\TextType;
use Symfony\Component\Form\Extension\Csrf\CsrfExtension;
use Symfony\Component\Form\Extension\HttpFoundation\HttpFoundationExtension;
use Symfony\Component\Form\Extension\Validator\ValidatorExtension;
use Symfony\Component\Form\FormBuilderInterface;
use Symfony\Component\Form\Forms;
use Symfony\Component\HttpFoundation\RedirectResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpFoundation\Session\Session;
use Symfony\Component\HttpFoundation\Session\Storage\MockArraySessionStorage;
use Symfony\Component\PasswordHasher\Hasher\UserPasswordHasherInterface;
use Symfony\Component\PropertyAccess\PropertyAccess;
use Symfony\Component\Routing\Generator\UrlGenerator;
use Symfony\Component\Routing\RequestContext;
use Symfony\Component\Security\Core\Authentication\AuthenticationTrustResolver;
use Symfony\Component\Security\Core\Authentication\Token\RememberMeToken;
use Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorage;
use Symfony\Component\Security\Core\Authentication\Token\UsernamePasswordToken;
use Symfony\Component\Security\Core\Authorization\AccessDecisionManager;
use Symfony\Component\Security\Core\Authorization\AuthorizationChecker;
use Symfony\Component\Security\Core\Authorization\Voter\AuthenticatedVoter;
use Symfony\Component\Security\Core\Exception\AccessDeniedException;
use Symfony\Component\Security\Core\Exception\BadCredentialsException;
use Symfony\Component\Security\Core\User\PasswordAuthenticatedUserInterface;
use Symfony\Component\Security\Csrf\CsrfTokenManager;
use Symfony\Component\Security\Csrf\TokenStorage\SessionTokenStorage;
use Symfony\Component\Security\Http\Event\LogoutEvent;
use Symfony\Component\Security\Http\EventListener\CookieClearingLogoutListener;
use Symfony\Component\Security\Http\EventListener\SessionLogoutListener;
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
    public string $phone = '';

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
expectException(AccessDeniedException::class, fn () => $account->update($user, $targetEmail, 'current-password', false), 'Remembered login could change the email using a current password.');
check($entityManager->flushes === 1 && count($events) === 1 && $message->sent === [], 'A remembered email change caused side effects.');
check($account->update($user, ' ' . strtoupper($targetEmail) . ' ', 'current-password', true), 'The email change request was rejected.');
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

// Exercise the controllers with the same isolated persistence and real Symfony logout listeners.
$requests = new RequestStack();
$tokens = new TokenStorage();
$csrf = new CsrfTokenManager(storage: new SessionTokenStorage($requests));
$forms = Forms::createFormFactoryBuilder()
    ->addExtension(new HttpFoundationExtension())
    ->addExtension(new ValidatorExtension(Validation::createValidator()))
    ->addExtension(new CsrfExtension($csrf))
    ->addTypeExtension(new class extends AbstractTypeExtension {
        public static function getExtendedTypes(): iterable
        {
            return [AccountForm::class];
        }

        public function buildForm(FormBuilderInterface $builder, array $options): void
        {
            $builder->add('phone', TextType::class, ['required' => false, 'empty_data' => '']);
        }
    })
    ->getFormFactory();
$container = new Container();
$container->set('form.factory', $forms);
$container->set('request_stack', $requests);
$container->set('router', new UrlGenerator(loadAuthRoutes(), new RequestContext()));
$container->set('security.token_storage', $tokens);
$container->set('security.authorization_checker', new AuthorizationChecker($tokens, new AccessDecisionManager([
    new AuthenticatedVoter(new AuthenticationTrustResolver()),
])));
$container->set('security.firewall.map', new class {
    public function getFirewallConfig(Request $request): FirewallConfig
    {
        return new FirewallConfig('main', 'unused');
    }
});
$logoutEvents = new EventDispatcher();
$logoutEvents->addListener(LogoutEvent::class, static function (LogoutEvent $event): void {
    $event->setResponse(new RedirectResponse('/configured-logout-target'));
});
$logoutEvents->addSubscriber(new SessionLogoutListener());
$logoutEvents->addSubscriber(new CookieClearingLogoutListener(['REMEMBERME' => ['path' => '/', 'domain' => null]]));
$container->set('security.firewall.event_dispatcher_locator', new ServiceLocator(['main' => static fn () => $logoutEvents]));
$container->set(Security::class, new Security($container));

$change = new AccountController($withoutEmail, $translator, new OAuthProviders(), new AccountDeletion(false, null, null), 'home', emailEnabled: false);
$change->setContainer($container);

$tokens->setToken(new RememberMeToken($user, 'main'));
$request = Request::create('/account', 'POST');
$request->setSession(new Session(new MockArraySessionStorage()));
$requests->push($request);
$request->request->set('account_form', [
    'fullName' => 'Remembered name',
    'phone' => '+374 10 555555',
    '_token' => $csrf->getToken('account_form')->getValue(),
]);
$flushes = $entityManager->flushes;
$response = $change->account($request);
check($response->getTargetUrl() === '/account'
    && $entityManager->flushes === $flushes + 1
    && $user->getFullName() === 'Remembered name'
    && $user->phone === '+374 10 555555',
    'A remembered session could not update the name and extended contact fields.',
);
$requests->pop();

$recoveryService = new AccountRecovery(
    $repository,
    $entityManager,
    $signer,
    new AuthMailer($factory, $signer),
    $passwordHasher,
    $dispatcher,
    new NullLogger(),
    $translator,
);
$limiter = new ReflectionClass(RecoveryLimiter::class)->newInstanceWithoutConstructor();
$recovery = new RecoveryController($recoveryService, $limiter, $translator, new NullLogger(), 'home');
$recovery->setContainer($container);
$message->fail = false;

$unrelated = new TestUser();
$unrelated->id = 777;
foreach ([
    ['password_change_form', $user, true],
    ['password_reset_form', clone $user, true],
    ['password_reset_form', $unrelated, false],
    ['password_reset_form', null, false],
] as [$formName, $sessionUser, $expectLogout]) {
    $user->setPassword('before-password-change');
    $token = $sessionUser === null ? null : new UsernamePasswordToken($sessionUser, 'main', $sessionUser->getRoles());
    $tokens->setToken($token);

    $request = Request::create('/ignored-by-controller', 'POST');
    $session = new Session(new MockArraySessionStorage());
    $session->set('session-marker', 'before');
    $sessionId = $session->getId();
    $request->setSession($session);
    $requests->push($request);
    $payload = [
        'newPassword' => ['first' => 'new-password', 'second' => 'new-password'],
        '_token' => $csrf->getToken($formName)->getValue(),
    ];
    if ($formName === 'password_change_form') {
        $request->request->set($formName, $payload + ['checkPassword' => 'current-password']);
        $response = $change->account($request);
    } else {
        $request->request->set($formName, $payload);
        $response = $recovery->passwordSet($request, (string) $id, $signer->restore($user)->token);
    }

    check($user->getPassword() === 'new-password-hash', 'A valid password change or reset failed.');
    check($response->getStatusCode() === Response::HTTP_SEE_OTHER && $response->getTargetUrl() === '/login', 'A password change or reset did not redirect to login.');
    $cookies = $response->headers->getCookies();
    if ($expectLogout) {
        check($tokens->getToken() === null && $session->getId() !== $sessionId && !$session->has('session-marker'), 'A changed password retained its existing session.');
        check(count($cookies) === 1 && $cookies[0]->getName() === 'REMEMBERME' && $cookies[0]->isCleared(), 'The login redirect lost the expired remember-me cookie.');
    } else {
        check($tokens->getToken() === $token && $session->getId() === $sessionId && $cookies === [], 'A password reset logged out an unrelated session.');
    }
    check(count($session->getFlashBag()->get('success')) === 1, 'Logout lost the success flash of a password change or reset.');
    $requests->pop();
}

echo "Account changes, email confirmation and password checks passed.\n";
