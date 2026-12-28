<?php

namespace Druidvav\AuthBundle\Tests;

use Doctrine\ORM\EntityManager;
use Druidvav\AuthBundle\Contract\AuthUserInterface;
use Druidvav\AuthBundle\Contract\AuthUserRepositoryInterface;
use Druidvav\AuthBundle\DvAuthBundle;
use Druidvav\AuthBundle\Email\AccountEmailFactory;
use Druidvav\AuthBundle\Email\AccountLinkSigner;
use Druidvav\AuthBundle\Email\AuthMailer;
use Druidvav\AuthBundle\Email\EmailContext;
use Druidvav\AuthBundle\Security\PasswordGenerator;
use Druidvav\AuthBundle\Security\ProgrammaticLogin;
use Druidvav\AuthBundle\Security\UserChecker;
use Druidvav\AuthBundle\Security\UserProvider;
use Druidvav\DvEmailBundle\DvEmailBundle;
use Druidvav\DvEmailBundle\Message\Message;
use LogicException;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\ServiceLocator;
use Symfony\Component\PropertyAccess\PropertyAccess;
use Symfony\Component\Security\Core\Exception\DisabledException;
use Symfony\Component\Security\Core\Exception\UnsupportedUserException;
use Symfony\Component\Security\Core\Exception\UserNotFoundException;
use Symfony\Component\Security\Core\Signature\Exception\InvalidSignatureException;
use Symfony\Component\Security\Core\User\InMemoryUser;

require __DIR__ . '/bootstrap.php';

$container = new ContainerBuilder();
$container->setParameter('kernel.bundles', ['DvEmailBundle' => DvEmailBundle::class]);
$container->setParameter('kernel.environment', 'test');
$container->setParameter('kernel.build_dir', sys_get_temp_dir());
(new DvAuthBundle())->getContainerExtension()->load([], $container);
foreach ([AuthMailer::class, PasswordGenerator::class, UserChecker::class] as $service) {
    check($container->hasDefinition($service), sprintf('Missing service "%s".', $service));
}
foreach ([ProgrammaticLogin::class, UserProvider::class] as $service) {
    check(!$container->hasDefinition($service), sprintf('Service "%s" must be wired by the application.', $service));
}

$user = new TestUser();
$unconfiguredFactory = new AccountEmailFactory(null);
expectException(LogicException::class, fn () => $unconfiguredFactory->passwordReset($user), 'Email creation was accepted without email configuration.');
$repository = new class ($user) implements AuthUserRepositoryInterface {
    public function __construct(private TestUser $user) {}

    public function findById(int $id): ?AuthUserInterface
    {
        return $id === $this->user->getId() ? $this->user : null;
    }

    public function findByEmail(string $email): ?AuthUserInterface
    {
        return $email === $this->user->getEmail() ? $this->user : null;
    }
};

// The double does not construct a Doctrine connection or call the real transaction method.
$entityManager = new class extends EntityManager {
    public int $transactions = 0;

    public function __construct() {}

    public function wrapInTransaction(callable $func): mixed
    {
        $this->transactions++;

        return $func($this);
    }
};

$provider = new UserProvider($repository, TestUser::class, $entityManager);
$otherUser = new InMemoryUser('other@example.com', 'password-hash');
$sessionUser = new class extends TestUser {};
$sessionUser->email = 'old@example.com';
$newUser = clone $user;
$newUser->id = null;
$deletedUser = clone $user;
$deletedUser->id++;

check($provider->supportsClass(TestUser::class), 'Configured user class is unsupported.');
check($provider->supportsClass($sessionUser::class), 'User subclasses must be supported.');
check(!$provider->supportsClass($otherUser::class), 'Unrelated user class is supported.');
check($provider->loadUserByIdentifier($user->getEmail()) === $user, 'User was not loaded by email.');
check($provider->refreshUser($sessionUser) === $user, 'Session user was not reloaded by ID.');

foreach ([
    fn () => $provider->loadUserByIdentifier('missing@example.com'),
    fn () => $provider->refreshUser($newUser),
    fn () => $provider->refreshUser($deletedUser),
    fn () => $provider->upgradePassword($newUser, 'new-hash'),
] as $action) {
    expectException(UserNotFoundException::class, $action, 'Missing user or ID was accepted.');
}
expectException(UnsupportedUserException::class, fn () => $provider->refreshUser($otherUser), 'Unrelated user was refreshed.');
expectException(UnsupportedUserException::class, fn () => $provider->upgradePassword($otherUser, 'new-hash'), 'Unrelated user password was upgraded.');
check($entityManager->transactions === 0, 'Invalid password upgrade started a transaction.');

$provider->upgradePassword($user, 'new-hash');
check($user->getPassword() === 'new-hash' && $entityManager->transactions === 1, 'Password upgrade did not use a transaction.');

$checker = new UserChecker();
$checker->checkPreAuth($user);
$checker->checkPreAuth($otherUser);
$user->loginAllowed = false;
expectException(DisabledException::class, fn () => $checker->checkPreAuth($user), 'Disabled account was allowed to sign in.');

$passwordGenerator = new PasswordGenerator();
check(preg_match('/\A[0-9a-f]{16}\z/', $passwordGenerator->generate()) === 1, 'Unexpected generated password format.');

$signer = new AccountLinkSigner(PropertyAccess::createPropertyAccessor(), 'isolated-auth-mailer-test-secret');
$emailContext = new EmailContext('Example', 'example.com', 'support@example.com');
$factory = new AccountEmailFactory($emailContext);
$factory->setDvEmailLocator(new ServiceLocator(['default' => static fn () => new Message()]));
$mailer = new AuthMailer($factory, $signer);

$registration = $mailer->registration($user, 'generated-password', 'ru');
check($registration->getTemplate() === 'user-registration/ru', 'Registration locale override was ignored.');
check($registration->getTo() === $user->getEmail(), 'Incorrect registration recipient.');
check($registration->getValue('password') === 'generated-password', 'Registration password was omitted.');
$signer->verifyActivation($user, $registration->getValue('token')->token);

$preview = $mailer->registrationPreview($newUser, 'hy');
check($preview->getTemplate() === 'user-registration/hy', 'Incorrect registration preview template.');
expectException(
    InvalidSignatureException::class,
    fn () => $signer->verifyActivation($user, $preview->getValue('token')->token),
    'Registration preview issued an activation link.',
);

$restore = $mailer->restore($user);
check($restore->getTemplate() === 'user-restore/en', 'User locale was not used.');
$signer->verifyRestore($user, $restore->getValue('token')->token);
$reset = $mailer->passwordReset($user, 'ru');
check($reset->getTemplate() === 'user-reset/ru', 'Incorrect password reset template.');

$notice = $mailer->changedToNewEmail($user);
check($notice->getTemplate() === 'user-email-changed/en', 'Incorrect email change template.');
$signer->verifyActivation($user, $notice->getValue('token')->token);

$oldAddress = $mailer->changedFromOldEmail($user, 'old@example.com');
check($oldAddress->getTemplate() === 'user-email-changed-old/en', 'Incorrect old address template.');
check($oldAddress->getTo() === 'old@example.com', 'Old address notice was addressed to the wrong recipient.');

$adminPassword = $mailer->passwordSetByAdmin($user, 'temporary-password');
check($adminPassword->getTemplate() === 'user-password-admin/en', 'Incorrect admin password template.');
check($adminPassword->getValue('password') === 'temporary-password', 'Admin password was omitted.');

foreach ([$registration, $preview, $restore, $reset, $notice, $oldAddress, $adminPassword] as $message) {
    check($message->getValue('email_context') === $emailContext, 'Email context was omitted.');
}

echo "Auth service checks passed.\n";
