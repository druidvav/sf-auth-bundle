<?php

namespace Druidvav\AuthBundle\Tests;

use Druidvav\AuthBundle\DvAuthBundle;
use Druidvav\AuthBundle\Email\AccountLinkSigner;
use Druidvav\AuthBundle\Email\SignedAccountLink;
use InvalidArgumentException;
use RuntimeException;
use Symfony\Component\Config\Definition\Exception\InvalidConfigurationException;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\PropertyAccess\PropertyAccess;
use Symfony\Component\Security\Core\Signature\Exception\ExpiredSignatureException;
use Symfony\Component\Security\Core\Signature\Exception\InvalidSignatureException;
use Symfony\Component\Security\Core\Signature\SignatureHasher;
use Symfony\Component\Security\Core\User\UserInterface;

require $argv[1] ?? dirname(__DIR__) . '/vendor/autoload.php';
require_once dirname(__DIR__) . '/src/Email/SignedAccountLink.php';
require_once dirname(__DIR__) . '/src/Email/AccountLinkSigner.php';

final class TestUser implements UserInterface
{
    public ?int $id = 15;
    public string $email = 'account@example.com';
    public bool $emailConfirmed = false;
    public string $password = 'stored-password-hash';

    public function getUserIdentifier(): string
    {
        return $this->email;
    }

    public function getRoles(): array
    {
        return ['ROLE_USER'];
    }

    public function eraseCredentials(): void {}
}

function check(bool $condition, string $message): void
{
    if (!$condition) {
        throw new RuntimeException($message);
    }
}

function expectException(string $exception, callable $action, string $message): void
{
    try {
        $action();
    } catch (\Throwable $error) {
        if ($error instanceof $exception) {
            return;
        }

        throw new RuntimeException($message, previous: $error);
    }

    throw new RuntimeException($message);
}

$accessor = PropertyAccess::createPropertyAccessor();
$secret = 'isolated-account-link-test-secret';
$signer = new AccountLinkSigner($accessor, $secret);
$user = new TestUser();

function linkLifetimes(array $config): array
{
    $container = new ContainerBuilder();
    $container->setParameter('kernel.environment', 'test');
    $container->setParameter('kernel.build_dir', sys_get_temp_dir());
    $extension = (new DvAuthBundle())->getContainerExtension();
    check($extension->getAlias() === 'dv_auth', 'Unexpected configuration key.');
    $extension->load([$config], $container);

    return array_slice($container->getDefinition(AccountLinkSigner::class)->getArguments(), 2);
}

check(linkLifetimes([]) === [604800, 86400], 'Unexpected default lifetimes.');
check(linkLifetimes(['activation_lifetime' => 60]) === [60, 86400], 'Activation override failed.');
check(linkLifetimes(['restore_lifetime' => 90]) === [604800, 90], 'Restore override failed.');
foreach (['activation_lifetime', 'restore_lifetime'] as $key) {
    expectException(InvalidConfigurationException::class, fn () => linkLifetimes([$key => 0]), 'Zero lifetime accepted.');
}

$custom = new AccountLinkSigner($accessor, $secret, 60, 90);
$start = time();
$customActivation = $custom->activation($user);
$customRestore = $custom->restore($user);
$end = time();
foreach ([[$customActivation, 60], [$customRestore, 90]] as [$link, $seconds]) {
    $expiry = $link->expirationTime->getTimestamp();
    check($expiry >= $start + $seconds && $expiry <= $end + $seconds, 'Incorrect custom lifetime.');
}
$signer->verifyActivation($user, $customActivation->token);
$signer->verifyRestore($user, $customRestore->token);

$issuedAt = time();
$activation = $signer->activation($user);
$restore = $signer->restore($user);
$issuedBy = time();

foreach ([[$activation, 7 * 86400], [$restore, 86400]] as [$link, $lifetime]) {
    $expires = $link->expirationTime->getTimestamp();
    check($expires >= $issuedAt + $lifetime && $expires <= $issuedBy + $lifetime, 'Incorrect link lifetime.');
    check(str_starts_with($link->token, $expires . '-'), 'Token and expirationTime must share a timestamp.');
    check(rawurlencode($link->token) === $link->token, 'Token must be safe in a URL path segment.');
}

$signer->verifyActivation($user, $activation->token);
$signer->verifyRestore($user, $restore->token);
expectException(InvalidSignatureException::class, fn () => $signer->verifyActivation($user, $restore->token), 'Restore token accepted for activation.');
expectException(InvalidSignatureException::class, fn () => $signer->verifyRestore($user, $activation->token), 'Activation token accepted for restore.');

foreach ([$activation->token, $restore->token] as $index => $token) {
    $verify = $index === 0 ? $signer->verifyActivation(...) : $signer->verifyRestore(...);
    [$expires, $hash] = explode('-', $token, 2);
    $tamperedHash = ($hash[0] === 'A' ? 'B' : 'A') . substr($hash, 1);
    foreach ([
        SignedAccountLink::preview()->token,
        '',
        $token . ' ',
        '0' . $token,
        '9999999999999999999-' . $hash,
        $expires . '/' . $hash,
        ($expires + 60) . '-' . $hash,
        $expires . '-' . $tamperedHash,
    ] as $invalidToken) {
        expectException(InvalidSignatureException::class, fn () => $verify($user, $invalidToken), 'Malformed, tampered or preview token accepted.');
    }
}

foreach ([
    ['activation', ['id', 'email', 'emailConfirmed'], $signer->verifyActivation(...)],
    ['restore', ['id', 'password'], $signer->verifyRestore(...)],
] as [$purpose, $properties, $verify]) {
    $hasher = new SignatureHasher(
        $accessor,
        $properties,
        hash_hmac('sha256', 'druidvav/auth-bundle:account-link:' . $purpose, $secret, true),
    );
    $expires = time() - 60;
    $expired = $expires . '-' . $hasher->computeSignatureHash($user, $expires);
    expectException(ExpiredSignatureException::class, fn () => $verify($user, $expired), 'Expired link accepted.');
}

$differentUser = clone $user;
$differentUser->id++;
expectException(InvalidSignatureException::class, fn () => $signer->verifyActivation($differentUser, $activation->token), 'Activation token accepted for a different ID.');
expectException(InvalidSignatureException::class, fn () => $signer->verifyRestore($differentUser, $restore->token), 'Restore token accepted for a different ID.');

$renamedUser = clone $user;
$renamedUser->email = 'other@example.com';
expectException(InvalidSignatureException::class, fn () => $signer->verifyActivation($renamedUser, $activation->token), 'Activation token accepted after an email change.');
expectException(InvalidSignatureException::class, fn () => $signer->verifyRestore($renamedUser, $restore->token), 'Restore token accepted after the identifier changed.');

$confirmedUser = clone $user;
$confirmedUser->emailConfirmed = true;
expectException(InvalidSignatureException::class, fn () => $signer->activation($confirmedUser), 'Issued an activation token for a confirmed user.');
expectException(InvalidSignatureException::class, fn () => $signer->verifyActivation($confirmedUser, $activation->token), 'Activation token accepted after confirmation.');
$signer->verifyRestore($confirmedUser, $restore->token);

$resetUser = clone $user;
$resetUser->password = 'updated-password-hash';
expectException(InvalidSignatureException::class, fn () => $signer->verifyRestore($resetUser, $restore->token), 'Restore token accepted after resetting the password.');
$signer->verifyActivation($resetUser, $activation->token);

$newUser = clone $user;
$newUser->id = null;
expectException(InvalidSignatureException::class, fn () => $signer->activation($newUser), 'Issued an activation token without a user ID.');
expectException(InvalidSignatureException::class, fn () => $signer->restore($newUser), 'Issued a restore token without a user ID.');
expectException(InvalidSignatureException::class, fn () => $signer->verifyActivation($newUser, $activation->token), 'Activation token accepted without a user ID.');
expectException(InvalidSignatureException::class, fn () => $signer->verifyRestore($newUser, $restore->token), 'Restore token accepted without a user ID.');

$rotatedSigner = new AccountLinkSigner($accessor, 'different-test-secret');
expectException(InvalidSignatureException::class, fn () => $rotatedSigner->verifyActivation($user, $activation->token), 'Activation token accepted after rotating the secret.');
expectException(InvalidSignatureException::class, fn () => $rotatedSigner->verifyRestore($user, $restore->token), 'Restore token accepted after rotating the secret.');
expectException(InvalidArgumentException::class, fn () => new AccountLinkSigner($accessor, ''), 'Empty secret accepted.');

echo "Account link signer checks passed.\n";
