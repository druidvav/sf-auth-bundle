<?php

namespace Druidvav\AuthBundle\OAuth;

use Druidvav\AuthBundle\Contract\AuthUserInterface;
use Druidvav\AuthBundle\Exception\OAuthEmailMissingException;
use Druidvav\AuthBundle\Exception\OAuthEmailNotVerifiedException;
use Druidvav\AuthBundle\Exception\OAuthLinkedToAnotherUserException;
use Symfony\Component\Lock\LockFactory;

final class OAuthAccountResolver
{
    public function __construct(private readonly LockFactory $lockFactory)
    {
    }

    /**
     * @template TUser of AuthUserInterface
     * @param callable(OAuthIdentity): ?TUser $findLinkedAccount
     * @param callable(string): ?TUser $findByEmail
     * @param (callable(TUser, OAuthIdentity): void)|null $saveBinding
     * @param (callable(string, OAuthIdentity): TUser)|null $register Persists the account and binding together.
     * @return ?TUser
     */
    public function resolve(
        OAuthIdentity $identity,
        callable $findLinkedAccount,
        callable $findByEmail,
        ?callable $saveBinding = null,
        ?callable $register = null,
    ): ?AuthUserInterface {
        return $this->withIdentityLock($identity, static function () use (
            $identity,
            $findLinkedAccount,
            $findByEmail,
            $saveBinding,
            $register,
        ): ?AuthUserInterface {
            $account = $findLinkedAccount($identity);
            if ($account === null) {
                $email = $identity->email;
                if ($email === null || trim($email) === '') {
                    throw new OAuthEmailMissingException();
                }

                if (!$identity->emailVerified) {
                    throw new OAuthEmailNotVerifiedException();
                }

                $account = $findByEmail($email);
                if ($account !== null && (!$account->isEmailConfirmed() || !$identity->matchesAuthoritativeEmail($account->getEmail()))) {
                    throw new OAuthEmailNotVerifiedException();
                }

                if ($account === null && $register !== null) {
                    $account = $register($email, $identity);

                    return $account->isLoginAllowed() ? $account : null;
                }
            }

            if ($account === null || !$account->isLoginAllowed()) {
                return null;
            }

            if ($saveBinding !== null) {
                $saveBinding($account, $identity);
            }

            return $account;
        });
    }

    /**
     * @template TUser of AuthUserInterface
     * @param TUser $account
     * @param callable(OAuthIdentity): ?TUser $findLinkedAccount
     * @param callable(TUser, OAuthIdentity): void $saveBinding
     * @return ?TUser
     */
    public function link(
        AuthUserInterface $account,
        OAuthIdentity $identity,
        callable $findLinkedAccount,
        callable $saveBinding,
    ): ?AuthUserInterface {
        return $this->withIdentityLock($identity, static function () use (
            $account,
            $identity,
            $findLinkedAccount,
            $saveBinding,
        ): ?AuthUserInterface {
            if ($account->getId() === null || !$account->isLoginAllowed()) {
                return null;
            }

            $linkedAccount = $findLinkedAccount($identity);
            if ($linkedAccount !== null) {
                if ($linkedAccount->getId() !== $account->getId()) {
                    throw new OAuthLinkedToAnotherUserException();
                }

                if (!$linkedAccount->isLoginAllowed()) {
                    return null;
                }

                $account = $linkedAccount;
            }

            $saveBinding($account, $identity);

            return $account;
        });
    }

    private function withIdentityLock(OAuthIdentity $identity, callable $operation): ?AuthUserInterface
    {
        $key = 'dv_auth.oauth.account.' . hash('sha256', $identity->resourceOwner . "\0" . $identity->externalId);
        $lock = $this->lockFactory->createLock($key, autoRelease: false);
        if (!$lock->acquire()) {
            return null;
        }

        try {
            return $operation();
        } finally {
            $lock->release();
        }
    }
}
