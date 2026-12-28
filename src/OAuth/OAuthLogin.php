<?php

namespace Druidvav\AuthBundle\OAuth;

use Druidvav\AuthBundle\Contract\AuthUserInterface;
use Druidvav\AuthBundle\Contract\OAuthAccountStorageInterface;
use Druidvav\AuthBundle\Exception\OAuthAccountException;
use Druidvav\AuthBundle\Exception\OAuthLinkedToAnotherUserException;
use Druidvav\SimpleOauthBundle\OAuth\Response\UserResponseInterface;
use Symfony\Component\Lock\Exception\ExceptionInterface as LockException;

final class OAuthLogin
{
    public function __construct(
        private readonly OAuthAccountResolver $accountResolver,
        private readonly OAuthAccountStorageInterface $accountStorage,
        private readonly bool $allowRegistration = false,
    ) {
    }

    public function loadUserByOAuth(string $service, UserResponseInterface $userInformation, string $locale): ?AuthUserInterface
    {
        try {
            return $this->accountResolver->resolve(
                $this->readIdentity($userInformation),
                $this->accountStorage->findLinkedUser(...),
                $this->accountStorage->findUserByEmail(...),
                $this->saveLink($service, $userInformation, isLogin: true),
                $this->allowRegistration
                    ? fn (string $email, OAuthIdentity $identity): AuthUserInterface => $this->accountStorage->registerUser(
                        $email,
                        $locale,
                        $identity,
                        $service,
                        $this->readTokens($userInformation),
                    )
                    : null,
            );
        } catch (OAuthLinkedToAnotherUserException|LockException $exception) {
            throw new OAuthAccountException(previous: $exception);
        }
    }

    public function linkUserToOAuth(AuthUserInterface $user, string $service, UserResponseInterface $userInformation): void
    {
        try {
            $account = $this->accountResolver->link(
                $user,
                $this->readIdentity($userInformation),
                $this->accountStorage->findLinkedUser(...),
                $this->saveLink($service, $userInformation, isLogin: false),
            );
        } catch (LockException $exception) {
            throw new OAuthAccountException(previous: $exception);
        }

        if ($account === null) {
            throw new OAuthAccountException();
        }
    }

    private function readIdentity(UserResponseInterface $userInformation): OAuthIdentity
    {
        $resourceOwner = $userInformation->getResourceOwner()->getName();
        $id = $userInformation->getUsername();
        $name = $userInformation->getRealName();
        $email = $userInformation->getEmail();
        $email = is_string($email) ? mb_strtolower(trim($email), 'UTF-8') : '';
        $data = $userInformation->getData();
        $data = is_array($data) ? $data : [];

        // Match the verified claim to the address supplied by the response.
        $claimedEmail = $data['email'] ?? null;
        $emailMatchesClaim = $email !== ''
            && is_string($claimedEmail)
            && $email === mb_strtolower(trim($claimedEmail), 'UTF-8');

        $emailVerified = match ($resourceOwner) {
            'google' => ($data['verified_email'] ?? null) === true,
            'apple' => in_array($data['email_verified'] ?? null, [true, 'true'], true),
            default => false,
        };
        $hostedDomain = $data['hd'] ?? null;
        $emailAuthoritative = match ($resourceOwner) {
            'google' => str_ends_with($email, '@gmail.com') || (is_string($hostedDomain) && trim($hostedDomain) !== ''),
            'apple' => true,
            default => false,
        };

        return new OAuthIdentity(
            $resourceOwner,
            is_string($id) || is_int($id) ? (string) $id : '',
            is_string($name) ? $name : null,
            $email !== '' ? $email : null,
            $emailMatchesClaim && $emailVerified,
            $emailMatchesClaim && $emailVerified && $emailAuthoritative,
        );
    }

    /** @return \Closure(AuthUserInterface, OAuthIdentity): void */
    private function saveLink(string $service, UserResponseInterface $userInformation, bool $isLogin): \Closure
    {
        return function (AuthUserInterface $user, OAuthIdentity $identity) use ($service, $userInformation, $isLogin): void {
            $this->accountStorage->saveLink(
                $user,
                $identity,
                $service,
                $this->readTokens($userInformation),
                $isLogin,
            );
        };
    }

    /** @return array{access_token: mixed, refresh_token: mixed, expires_in: mixed} */
    private function readTokens(UserResponseInterface $userInformation): array
    {
        return [
            'access_token' => $userInformation->getAccessToken(),
            'refresh_token' => $userInformation->getRefreshToken(),
            'expires_in' => $userInformation->getExpiresIn(),
        ];
    }
}
