<?php

namespace Druidvav\AuthBundle\Tests;

use Doctrine\Bundle\DoctrineBundle\Registry;
use Doctrine\DBAL\LockMode;
use Doctrine\ORM\EntityManager;
use Doctrine\ORM\NonUniqueResultException;
use Doctrine\ORM\Query;
use Doctrine\ORM\QueryBuilder;
use Doctrine\Persistence\ObjectManager;
use Druidvav\AuthBundle\Contract\LocaleAwareUserInterface;
use Druidvav\AuthBundle\Contract\OAuthUserInterface;
use Druidvav\AuthBundle\Email\AccountEmailFactory;
use Druidvav\AuthBundle\Email\AccountLinkSigner;
use Druidvav\AuthBundle\Email\AuthMailer;
use Druidvav\AuthBundle\Email\EmailContext;
use Druidvav\AuthBundle\Entity\AbstractUserOAuth;
use Druidvav\AuthBundle\Event\OAuthUserRegistered;
use Druidvav\AuthBundle\Exception\OAuthAccountException;
use Druidvav\AuthBundle\Exception\OAuthEmailMissingException;
use Druidvav\AuthBundle\Exception\OAuthEmailNotVerifiedException;
use Druidvav\AuthBundle\Exception\OAuthLinkedToAnotherUserException;
use Druidvav\AuthBundle\OAuth\OAuthAccountResolver;
use Druidvav\AuthBundle\OAuth\OAuthIdentity;
use Druidvav\AuthBundle\OAuth\OAuthLogin;
use Druidvav\AuthBundle\OAuth\OAuthProviders;
use Druidvav\AuthBundle\OAuth\UserOAuthService;
use Druidvav\AuthBundle\Repository\UserOAuthRepository;
use Druidvav\DvEmailBundle\Message\Message;
use Druidvav\SimpleOauthBundle\OAuth\OAuthToken;
use Druidvav\SimpleOauthBundle\OAuth\ResourceOwner\GoogleResourceOwner;
use Druidvav\SimpleOauthBundle\OAuth\Response\PathUserResponse;
use Psr\Log\NullLogger;
use RuntimeException;
use Symfony\Component\DependencyInjection\ServiceLocator;
use Symfony\Component\EventDispatcher\EventDispatcher;
use Symfony\Component\Lock\LockFactory;
use Symfony\Component\Lock\Store\InMemoryStore;
use Symfony\Component\PropertyAccess\PropertyAccess;
use Symfony\Component\Validator\Validation;

require __DIR__ . '/bootstrap.php';

class PersistenceTestUser extends TestUser implements OAuthUserInterface
{
    public ?int $id = null;
    public ?string $password = null;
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
}

final class LocaleAwarePersistenceTestUser extends PersistenceTestUser implements LocaleAwareUserInterface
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

$repository = new class extends UserOAuthRepository {
    public ?OAuthUserInterface $user = null;
    public ?AbstractUserOAuth $link = null;
    public array $removed = [];
    public bool $failRegistration = false;
    public bool $mutableLocale = true;
    public bool $ambiguousIdentity = false;
    public int $confirmations = 0;

    public function __construct()
    {
    }

    public function createUser(): OAuthUserInterface
    {
        return $this->mutableLocale ? new LocaleAwarePersistenceTestUser() : new PersistenceTestUser();
    }

    public function createLink(OAuthUserInterface $user): AbstractUserOAuth
    {
        $link = new class extends AbstractUserOAuth {
            private OAuthUserInterface $user;

            public function setUser(OAuthUserInterface $user): static
            {
                $this->user = $user;

                return $this;
            }

            public function getUser(): OAuthUserInterface
            {
                return $this->user;
            }
        };

        return $link->setUser($user);
    }

    public function findLink(string $resourceOwner, string $externalId): ?AbstractUserOAuth
    {
        if ($this->ambiguousIdentity) {
            throw new NonUniqueResultException();
        }
        if ($this->link?->getResourceOwner() === $resourceOwner && $this->link->getExternalId() === $externalId) {
            return $this->link;
        }

        return null;
    }

    public function findUserByEmail(string $email): ?OAuthUserInterface
    {
        return $this->user?->getEmail() === mb_strtolower($email) ? $this->user : null;
    }

    public function saveRegistration(OAuthUserInterface $user, AbstractUserOAuth $link): void
    {
        if ($this->failRegistration) {
            throw new RuntimeException('Simulated failure before saving the registration.');
        }

        check($link->getUser() === $user, 'Registration did not associate the new account with its first link.');
        check($user->getLocale() === ($this->mutableLocale ? 'hy' : 'en'), 'OAuth changed a fixed locale or saved before setting the mutable locale.');
        $user->id = 15;
        $this->user = $user;
        $this->link = $link;
    }

    public function saveLink(AbstractUserOAuth $link): void
    {
        $this->link = $link;
    }

    public function saveLinkAndConfirmEmail(AbstractUserOAuth $link, OAuthIdentity $identity): void
    {
        check($link === $this->link, 'A promotion did not use the existing binding.');
        check($identity->matchesAuthoritativeEmail($link->getUser()->getEmail()), 'A promotion used an untrusted address.');
        $link->getUser()->setEmailConfirmed(true);
        ++$this->confirmations;
    }

    public function removeLink(OAuthUserInterface $user, int $id): bool
    {
        $this->removed[] = [$user, $id];

        return true;
    }
};

$mail = (object) ['sent' => 0, 'last' => null, 'fail' => false];
$factory = new AccountEmailFactory(new EmailContext('Example', 'example.com', 'support@example.com'));
$factory->setDvEmailLocator(new ServiceLocator([
    'default' => static fn () => new class($mail) extends Message {
        public function __construct(private object $mail)
        {
            parent::__construct();
        }

        public function send(string $alias = 'default'): Message
        {
            $this->mail->last = $this;
            if ($this->mail->fail) {
                throw new RuntimeException('Simulated mail delivery failure.');
            }
            ++$this->mail->sent;

            return $this;
        }
    },
]));
$signer = new AccountLinkSigner(PropertyAccess::createPropertyAccessor(), 'isolated-oauth-persistence-test-secret');
$mailer = new AuthMailer($factory, $signer);
$dispatcher = new EventDispatcher();
$registered = [];
$dispatcher->addListener(OAuthUserRegistered::class, static function (OAuthUserRegistered $event) use ($repository, &$registered): void {
    check($event->user === $repository->user && $repository->link?->getUser() === $event->user, 'Event ran before registration was saved.');
    $registered[] = $event->user;
});
$validator = Validation::createValidator();
$logger = new NullLogger();
$service = new UserOAuthService($repository, $validator, $mailer, $dispatcher, $logger, allowRegistration: true);
$disabled = new UserOAuthService($repository, $validator, $mailer, $dispatcher, $logger);
$withoutMailer = new UserOAuthService($repository, $validator, null, $dispatcher, $logger, allowRegistration: true);

$identity = new OAuthIdentity('google', 'external-id', 'OAuth User', 'OAuth@Example.com', true);
$tokens = ['access_token' => 'example-access', 'refresh_token' => 'example-refresh', 'expires_in' => 3600];
$register = static fn (UserOAuthService $storage, string $email = 'OAuth@Example.com') => $storage->registerUser($email, 'hy', $identity, 'google', $tokens);
expectException(OAuthAccountException::class, fn () => $register($disabled), 'Registration was enabled by default.');
expectException(OAuthAccountException::class, fn () => $register($withoutMailer), 'Registration was allowed without a mailer.');
check($repository->user === null && $repository->link === null && $registered === [], 'Registration without a mailer caused side effects.');
expectException(OAuthEmailMissingException::class, fn () => $register($service, 'invalid-email'), 'Invalid email was accepted.');
$repository->failRegistration = true;
expectException(OAuthAccountException::class, fn () => $register($service), 'Persistence failure was not converted to an OAuth error.');
check($registered === [] && $mail->sent === 0, 'Failed registration dispatched an event or sent mail.');

$repository->failRegistration = false;
$user = $register($service);
check($user->getEmail() === 'oauth@example.com', 'New user email was not normalized.');
check($user->getPassword() === null && !$user->isEmailConfirmed(), 'OAuth registration set a password or confirmed the email.');
check($user->getLocale() === 'hy' && $user->getFullName() === 'OAuth User', 'OAuth registration lost locale or name.');
check($registered === [$user], 'OAuth registration did not dispatch its event once.');
check($mail->sent === 1 && $mail->last->getTo() === $user->getEmail() && $mail->last->getTemplate() === 'user-registration/hy', 'OAuth registration did not send the activation email.');
check(($mail->last->getVars()['password'] ?? '') === '', 'Activation email received a password.');
$signer->verifyActivation($user, $mail->last->getValue('token')->token);
check($service->findUserByEmail('OAUTH@EXAMPLE.COM') === $user && $service->findLinkedUser($identity) === $user, 'The registered account could not be found.');
check($withoutMailer->findUserByEmail('OAUTH@EXAMPLE.COM') === $user && $withoutMailer->findLinkedUser($identity) === $user, 'An existing OAuth account could not be found without a mailer.');
expectException(OAuthAccountException::class, fn () => $register($service), 'An existing email was registered again.');

$appleIdentity = new OAuthIdentity('apple', 'another-id', null, 'oauth@example.com', true, emailAuthoritative: true);
$service->saveLink($user, $appleIdentity, 'apple', $tokens, isLogin: false);
$link = $repository->link;
check($link->getService() === 'apple' && $link->getAccessToken() === $tokens, 'Explicit binding was not saved.');
$service->saveLink($user, $appleIdentity, 'apple', $tokens, isLogin: false);
check(!$user->isEmailConfirmed() && $repository->confirmations === 0, 'Explicit linking confirmed an email address.');
$appleIdentityWithoutEmail = new OAuthIdentity('apple', 'another-id', 'Provider Name', null, false);
$user->setFullName('');
$service->saveLink($user, $appleIdentityWithoutEmail, 'apple', $tokens, isLogin: true);
check($repository->link === $link && $link->getExternalEmail() === 'oauth@example.com', 'Refreshing a binding lost the existing link or email.');
check($user->getFullName() === 'Provider Name', 'Reusing a link did not hydrate an empty user name.');
check(!$user->isEmailConfirmed(), 'Returning login confirmed a cached provider email.');
foreach ([
    new OAuthIdentity('apple', 'another-id', null, 'new@example.com', true, emailAuthoritative: true),
    new OAuthIdentity('apple', 'another-id', null, 'oauth@example.com', false, emailAuthoritative: true),
    new OAuthIdentity('apple', 'another-id', null, 'oauth@example.com', true),
] as $untrustedIdentity) {
    $service->saveLink($user, $untrustedIdentity, 'apple', $tokens, isLogin: true);
    check(!$user->isEmailConfirmed(), 'Returning login confirmed a different or untrusted address.');
}
$service->saveLink($user, $appleIdentity, 'apple', $tokens, isLogin: true);
check($user->isEmailConfirmed() && $repository->confirmations === 1 && $mail->sent === 1, 'Returning login did not promote the address without sending another mail.');

$otherUser = new PersistenceTestUser();
$otherUser->id = 16;
expectException(OAuthLinkedToAnotherUserException::class, fn () => $service->saveLink($otherUser, $appleIdentity, 'apple', $tokens, false), 'Another user replaced an existing binding.');
$repository->ambiguousIdentity = true;
expectException(OAuthLinkedToAnotherUserException::class, fn () => $service->findLinkedUser($appleIdentity), 'An ambiguous binding did not fail closed.');

check(!$service->removeLink($user, 'invalid-id') && $repository->removed === [], 'Invalid unlink ID reached persistence.');
check($service->removeLink($user, '7') && $repository->removed === [[$user, 7]], 'Valid unlink did not reach persistence.');

$repository->mutableLocale = false;
$fixedUser = $register($service, 'fixed@example.com');
check($fixedUser->getLocale() === 'en', 'OAuth registration changed the fixed account locale.');
check($registered === [$user, $fixedUser], 'OAuth registration did not dispatch the fixed-locale account event.');
check($mail->sent === 2 && $mail->last->getTo() === $fixedUser->getEmail() && $mail->last->getTemplate() === 'user-registration/hy', 'OAuth email did not use the supplied locale for a fixed-locale account.');

$repository->ambiguousIdentity = false;
$login = new OAuthLogin(new OAuthAccountResolver(new LockFactory(new InMemoryStore())), $service, allowRegistration: true);
$profile = static function (string $provider, array $data, string $emailPath = 'email'): PathUserResponse {
    $owner = new class($provider) extends GoogleResourceOwner {
        public function __construct(private readonly string $provider) {}

        public function getName()
        {
            return $this->provider;
        }
    };
    $response = new PathUserResponse();
    $response->setResourceOwner($owner);
    $response->setPaths(['identifier' => 'id', 'email' => $emailPath]);
    $response->setData($data + ['id' => 'fixture']);
    $response->setOAuthToken(new OAuthToken('fixture-access'));

    return $response;
};

foreach ([
    ['google', ['email' => ' User@GMAIL.com ', 'verified_email' => true], true],
    ['google', ['email' => 'user@workspace.example', 'verified_email' => true, 'hd' => 'workspace.example'], true],
    ['google', ['email' => 'user@third-party.example', 'verified_email' => true], false],
    ['google', ['email' => 'user@third-party.example', 'verified_email' => true, 'hd' => ' '], false],
    ['apple', ['email' => 'user@privaterelay.appleid.com', 'email_verified' => 'true'], true],
    ['apple', ['email' => 'user@example.com', 'email_verified' => true], true],
] as [$provider, $claims, $confirmed]) {
    $repository->user = null;
    $repository->link = null;
    $registeredUser = $login->loadUserByOAuth($provider, $profile($provider, $claims), 'hy');
    check($registeredUser?->isEmailConfirmed() === $confirmed, 'OAuth registration applied the wrong provider email policy.');
    check($registeredUser->getEmail() === mb_strtolower(trim($claims['email'])), 'OAuth registration saved an unnormalized address.');
    check($mail->last->getTemplate() === ($confirmed ? 'user-welcome/hy' : 'user-registration/hy'), 'OAuth registration selected the wrong email template.');
    check(array_key_exists('token', $mail->last->getVars()) === !$confirmed, 'OAuth registration included a token for a confirmed account or omitted it for an unconfirmed one.');
}
$repository->user = null;
$repository->link = null;
foreach ([
    ['google', ['email' => 'user@gmail.com', 'verified_email' => 'true'], 'email'],
    ['apple', ['email' => 'user@example.com', 'email_verified' => 'false'], 'email'],
    ['apple', ['email' => 'user@example.com', 'email_verified' => true, 'other' => 'different@example.com'], 'other'],
] as [$provider, $claims, $emailPath]) {
    expectException(
        OAuthEmailNotVerifiedException::class,
        fn () => $login->loadUserByOAuth($provider, $profile($provider, $claims, $emailPath), 'hy'),
        'OAuth registration accepted an unverified or mismatched provider claim.',
    );
}

$mail->fail = true;
$user = $login->loadUserByOAuth('google', $profile('google', ['email' => 'user@gmail.com', 'verified_email' => true]), 'hy');
check($user?->isEmailConfirmed() === true && $repository->user === $user, 'A welcome mail failure prevented sign-in for a confirmed account.');

// Exercise the actual repository method with an ORM fixture that has no connection.
$em = new class extends EntityManager {
    public bool $inTransaction = false;
    public ?array $state = null;
    public array $writes = [];

    public function __construct() {}

    public function wrapInTransaction(callable $func): mixed
    {
        $this->inTransaction = true;
        try {
            return $func($this);
        } finally {
            $this->inTransaction = false;
        }
    }

    public function createQueryBuilder(): QueryBuilder
    {
        return new class($this) extends QueryBuilder {
            public function __construct(private readonly EntityManager $manager)
            {
                parent::__construct($manager);
            }

            public function getQuery(): Query
            {
                check($this->getParameter('id')?->getValue() === 15, 'The row lock did not select the bound account.');

                return new class($this->manager) extends Query {
                    private ?LockMode $lock = null;

                    public function __construct(private readonly EntityManager $manager) {}

                    public function setLockMode(LockMode|int $lockMode): self
                    {
                        $this->lock = $lockMode;

                        return $this;
                    }

                    public function getOneOrNullResult(string|int|null $hydrationMode = null): mixed
                    {
                        check($this->manager->inTransaction && $this->lock === LockMode::PESSIMISTIC_WRITE, 'The address was read without a write lock.');
                        check($hydrationMode === Query::HYDRATE_ARRAY, 'The lock query hydrated into the managed account.');

                        return $this->manager->state;
                    }
                };
            }
        };
    }

    public function persist(object $object): void
    {
        check($this->inTransaction, 'The link was persisted outside the promotion transaction.');
        $this->writes[] = $object;
    }
};
$registry = new class($em) extends Registry {
    public function __construct(private readonly EntityManager $manager) {}

    public function getManagerForClass(string $class): ?ObjectManager
    {
        return $this->manager;
    }
};
$link = $repository->link;
$orm = new UserOAuthRepository($registry, $user::class, $link::class, new OAuthProviders());
$trustedEmail = new OAuthIdentity('google', 'fixture', null, 'USER@gmail.com', true, emailAuthoritative: true);
$user->setEmailConfirmed(false);
$em->state = ['email' => 'changed@gmail.com', 'active' => true];
$orm->saveLinkAndConfirmEmail($link, $trustedEmail);
check(!$user->isEmailConfirmed(), 'An email changed after loading the account was confirmed.');
$em->state = ['email' => $user->getEmail(), 'active' => true];
$orm->saveLinkAndConfirmEmail($link, $trustedEmail);
check($user->isEmailConfirmed() && $em->writes === [$link, $link], 'The locked match did not confirm the email and preserve link persistence.');

$user->setEmailConfirmed(false);
foreach ([null, ['email' => $user->getEmail(), 'active' => false]] as $em->state) {
    expectException(OAuthAccountException::class, fn () => $orm->saveLinkAndConfirmEmail($link, $trustedEmail), 'A missing or inactive account was allowed to promote its email.');
    check(!$user->isEmailConfirmed() && $em->writes === [$link, $link], 'A missing or inactive account caused a promotion write.');
}

echo "OAuth persistence checks passed.\n";
