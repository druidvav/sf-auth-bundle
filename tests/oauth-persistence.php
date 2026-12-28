<?php

namespace Druidvav\AuthBundle\Tests;

use Doctrine\ORM\NonUniqueResultException;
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
use Druidvav\AuthBundle\Exception\OAuthLinkedToAnotherUserException;
use Druidvav\AuthBundle\OAuth\OAuthIdentity;
use Druidvav\AuthBundle\OAuth\UserOAuthService;
use Druidvav\AuthBundle\Repository\UserOAuthRepository;
use Druidvav\DvEmailBundle\Message\Message;
use Psr\Log\NullLogger;
use RuntimeException;
use Symfony\Component\DependencyInjection\ServiceLocator;
use Symfony\Component\EventDispatcher\EventDispatcher;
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

    public function removeLink(OAuthUserInterface $user, int $id): bool
    {
        $this->removed[] = [$user, $id];

        return true;
    }
};

$message = new class extends Message {
    public int $sent = 0;

    public function send(string $alias = 'default'): Message
    {
        ++$this->sent;

        return $this;
    }
};
$factory = new AccountEmailFactory(new EmailContext('Example', 'example.com', 'support@example.com'));
$factory->setDvEmailLocator(new ServiceLocator(['default' => static fn () => $message]));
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
check($registered === [] && $message->sent === 0, 'Failed registration dispatched an event or sent mail.');

$repository->failRegistration = false;
$user = $register($service);
check($user->getEmail() === 'oauth@example.com', 'New user email was not normalized.');
check($user->getPassword() === null && !$user->isEmailConfirmed(), 'OAuth registration set a password or confirmed the email.');
check($user->getLocale() === 'hy' && $user->getFullName() === 'OAuth User', 'OAuth registration lost locale or name.');
check($registered === [$user], 'OAuth registration did not dispatch its event once.');
check($message->sent === 1 && $message->getTo() === $user->getEmail() && $message->getTemplate() === 'user-registration/hy', 'OAuth registration did not send the activation email.');
check(($message->getVars()['password'] ?? '') === '', 'Activation email received a password.');
$signer->verifyActivation($user, $message->getValue('token')->token);
check($service->findUserByEmail('OAUTH@EXAMPLE.COM') === $user && $service->findLinkedUser($identity) === $user, 'The registered account could not be found.');
check($withoutMailer->findUserByEmail('OAUTH@EXAMPLE.COM') === $user && $withoutMailer->findLinkedUser($identity) === $user, 'An existing OAuth account could not be found without a mailer.');
expectException(OAuthAccountException::class, fn () => $register($service), 'An existing email was registered again.');

$appleIdentity = new OAuthIdentity('apple', 'another-id', null, 'oauth@example.com', true);
$service->saveLink($user, $appleIdentity, 'apple', $tokens, hydrateUserName: false);
$link = $repository->link;
check($link->getService() === 'apple' && $link->getAccessToken() === $tokens, 'Explicit binding was not saved.');
$appleIdentityWithoutEmail = new OAuthIdentity('apple', 'another-id', 'Provider Name', null, false);
$user->setFullName('');
$service->saveLink($user, $appleIdentityWithoutEmail, 'apple', $tokens, hydrateUserName: true);
check($repository->link === $link && $link->getExternalEmail() === 'oauth@example.com', 'Refreshing a binding lost the existing link or email.');
check($user->getFullName() === 'Provider Name', 'Reusing a link did not hydrate an empty user name.');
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
check($message->sent === 2 && $message->getTo() === $fixedUser->getEmail() && $message->getTemplate() === 'user-registration/hy', 'OAuth email did not use the supplied locale for a fixed-locale account.');

echo "OAuth persistence checks passed.\n";
