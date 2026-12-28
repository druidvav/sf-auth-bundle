<?php

namespace Druidvav\AuthBundle\Contract;

use Druidvav\AuthBundle\Exception\OAuthAccountException;
use Druidvav\AuthBundle\Exception\OAuthEmailMissingException;
use Druidvav\AuthBundle\Exception\OAuthLinkedToAnotherUserException;
use Druidvav\AuthBundle\OAuth\OAuthIdentity;

interface OAuthAccountStorageInterface
{
    /** @throws OAuthLinkedToAnotherUserException if the binding is ambiguous */
    public function findLinkedUser(OAuthIdentity $identity): ?AuthUserInterface;

    /** @throws OAuthAccountException if the email is ambiguous */
    public function findUserByEmail(string $email): ?AuthUserInterface;

    /**
     * Atomically persist the account and its first OAuth binding.
     *
     * @param array{access_token: mixed, refresh_token: mixed, expires_in: mixed} $tokens
     * @throws OAuthAccountException if registration fails
     * @throws OAuthEmailMissingException if the email cannot be used for registration
     */
    public function registerUser(
        string $email,
        string $locale,
        OAuthIdentity $identity,
        string $service,
        array $tokens,
    ): AuthUserInterface;

    /**
     * @param array{access_token: mixed, refresh_token: mixed, expires_in: mixed} $tokens
     * @param bool $isLogin True during sign-in, false during explicit linking.
     * @throws OAuthLinkedToAnotherUserException
     */
    public function saveLink(
        AuthUserInterface $user,
        OAuthIdentity $identity,
        string $service,
        array $tokens,
        bool $isLogin,
    ): void;

    /** Return false when no matching link can be removed from this account. */
    public function removeLink(AuthUserInterface $user, string $id): bool;
}
