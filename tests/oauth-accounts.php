<?php

namespace Druidvav\AuthBundle\Tests;

use Druidvav\AuthBundle\Exception\OAuthEmailMissingException;
use Druidvav\AuthBundle\Exception\OAuthEmailNotVerifiedException;
use Druidvav\AuthBundle\Exception\OAuthExternalIdMissingException;
use Druidvav\AuthBundle\Exception\OAuthLinkedToAnotherUserException;
use Druidvav\AuthBundle\OAuth\OAuthAccountResolver;
use Druidvav\AuthBundle\OAuth\OAuthIdentity;
use Symfony\Component\Lock\LockFactory;
use Symfony\Component\Lock\Store\InMemoryStore;

require __DIR__ . '/bootstrap.php';

$resolver = new OAuthAccountResolver(new LockFactory(new InMemoryStore()));
$account = new TestUser();
$account->emailConfirmed = true;
$otherAccount = clone $account;
$otherAccount->id = 27;
$otherAccount->email = 'someone-else@example.com';

$links = ['provider' => ['linked' => $account]];
$writes = 0;
$emailReads = 0;
$registrations = 0;
$findLinked = static function (OAuthIdentity $identity) use (&$links): ?TestUser {
    return $links[$identity->resourceOwner][$identity->externalId] ?? null;
};
$findByEmail = static function (string $email) use ($account, $otherAccount, &$emailReads): ?TestUser {
    ++$emailReads;

    return match ($email) {
        $account->email => $account,
        $otherAccount->email => $otherAccount,
        default => null,
    };
};
$save = static function (TestUser $account, OAuthIdentity $identity) use (&$links, &$writes): void {
    ++$writes;
    $links[$identity->resourceOwner][$identity->externalId] = $account;
};
$register = static function (string $email, OAuthIdentity $identity) use (&$registrations, &$links): TestUser {
    ++$registrations;
    $user = new TestUser();
    $user->id = 28;
    $user->email = $email;
    $links[$identity->resourceOwner][$identity->externalId] = $user;

    return $user;
};

expectException(
    OAuthExternalIdMissingException::class,
    fn () => new OAuthIdentity('provider', ' ', null, $account->email, true),
    'An empty external ID was accepted.',
);

$linked = new OAuthIdentity('provider', 'linked', null, null, false);
check($resolver->resolve($linked, $findLinked, $findByEmail, $save) === $account, 'Established link requires email.');
$changedEmail = new OAuthIdentity('provider', 'linked', null, $otherAccount->email, true);
check($resolver->resolve($changedEmail, $findLinked, $findByEmail, $save) === $account, 'Email took precedence over the established link.');
check($emailReads === 0 && $writes === 2, 'Established links should update without an email lookup.');

$account->loginAllowed = false;
check($resolver->resolve($linked, $findLinked, $findByEmail, $save) === null, 'Disabled linked account was allowed to sign in.');
check($resolver->link($account, $linked, $findLinked, $save) === null, 'Disabled account could link explicitly.');
check($writes === 2, 'Disabled account caused a binding write.');
$account->loginAllowed = true;

$unlinked = new OAuthIdentity('other-provider', 'linked', null, null, false);
expectException(
    OAuthEmailMissingException::class,
    fn () => $resolver->resolve($unlinked, $findLinked, $findByEmail, $save, $register),
    'An external ID from another provider matched an established link.',
);

$unverified = new OAuthIdentity('provider', 'pending', null, $account->email, false);
expectException(
    OAuthEmailNotVerifiedException::class,
    fn () => $resolver->resolve($unverified, $findLinked, $findByEmail, $save, $register),
    'An unverified provider email matched a confirmed account.',
);

$nonAuthoritative = new OAuthIdentity('google', 'pending', null, $account->email, true);
expectException(
    OAuthEmailNotVerifiedException::class,
    fn () => $resolver->resolve($nonAuthoritative, $findLinked, $findByEmail, $save, $register),
    'A non-authoritative provider email matched a confirmed local account.',
);

$verified = new OAuthIdentity('provider', 'pending', null, $account->email, true, emailAuthoritative: true);
$account->emailConfirmed = false;
expectException(
    OAuthEmailNotVerifiedException::class,
    fn () => $resolver->resolve($verified, $findLinked, $findByEmail, $save, $register),
    'A verified provider email matched an unconfirmed local account.',
);
$account->emailConfirmed = true;
$account->loginAllowed = false;
check($resolver->resolve($verified, $findLinked, $findByEmail, $save, $register) === null, 'Disabled email match was allowed to sign in.');
check($writes === 2 && $registrations === 0, 'An unsafe email match performed writes.');
$account->loginAllowed = true;
check($resolver->resolve($verified, $findLinked, $findByEmail) === $account, 'Verified email lookup requires a binding writer.');
check($findLinked($verified) === null, 'Optional binding was written.');
check($resolver->resolve($verified, $findLinked, $findByEmail, $save, $register) === $account, 'Verified local account could not sign in.');
check($findLinked($verified) === $account && $registrations === 0, 'Verified email match did not bind the existing account.');

$unverifiedSignup = new OAuthIdentity('provider', 'new', null, 'new@example.com', false);
expectException(
    OAuthEmailNotVerifiedException::class,
    fn () => $resolver->resolve($unverifiedSignup, $findLinked, $findByEmail, $save, $register),
    'Registration was accepted for an unverified email.',
);
check($registrations === 0 && $findLinked($unverifiedSignup) === null, 'Unverified signup performed writes.');

$signup = new OAuthIdentity('provider', 'new', null, 'new@example.com', true);
check($resolver->resolve($signup, $findLinked, $findByEmail, $save) === null, 'Optional registration was required for an unknown email.');
$writesBeforeSignup = $writes;
$new = $resolver->resolve($signup, $findLinked, $findByEmail, $save, $register);
check($new?->email === $signup->email && $findLinked($signup) === $new && $registrations === 1, 'Verified signup did not register and bind.');
check($writes === $writesBeforeSignup, 'Signup tried to write the new binding a second time.');

$beforeExplicitLink = $writes;
$beforeEmailReads = $emailReads;
expectException(
    OAuthLinkedToAnotherUserException::class,
    fn () => $resolver->link($otherAccount, $linked, $findLinked, $save),
    'Explicit linking moved the provider identity to another account.',
);
check($writes === $beforeExplicitLink, 'Conflicting explicit link performed a write.');
check($resolver->link(clone $account, $linked, $findLinked, $save) === $account, 'Explicit linking did not recognize the same local account ID.');
check($resolver->link($otherAccount, $unlinked, $findLinked, $save) === $otherAccount, 'Explicit linking required a verified email.');
check($emailReads === $beforeEmailReads, 'Explicit linking looked up accounts by provider email.');

$contended = new OAuthIdentity('provider', 'contended', null, null, false);
$result = $resolver->link(
    $account,
    $contended,
    $findLinked,
    function (TestUser $user, OAuthIdentity $identity) use ($resolver, $otherAccount, $findLinked, $save): void {
        check($resolver->link($otherAccount, $identity, $findLinked, $save) === null, 'Concurrent binding acquired the same lock.');
        $save($user, $identity);
    },
);
check($result === $account && $findLinked($contended) === $account, 'Contended linking did not retain the intended owner.');

echo "OAuth account tests passed.\n";
