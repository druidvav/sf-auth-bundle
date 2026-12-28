<?php

namespace Druidvav\AuthBundle\Security;

use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\Security\Core\Authentication\Token\RememberMeToken;
use Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorageInterface;
use Symfony\Component\Security\Core\Authentication\Token\SwitchUserToken;
use Symfony\Component\Security\Core\Authentication\Token\TokenInterface;
use Symfony\Component\Security\Core\User\UserInterface;

final readonly class RecentFullAuthentication
{
    private const string ATTRIBUTE = 'dv_auth.full_authentication_at';
    private const int MAX_AGE = 600;

    public function __construct(private TokenStorageInterface $tokenStorage)
    {
    }

    public function record(TokenInterface $token): void
    {
        if ($this->isFullToken($token)) {
            $token->setAttribute(self::ATTRIBUTE, time());
        }
    }

    public function isRecent(Request $request): bool
    {
        $token = $this->tokenStorage->getToken();
        if (!$request->hasSession() || !$this->isFullToken($token) || !$token->hasAttribute(self::ATTRIBUTE)) {
            return false;
        }

        $authenticatedAt = $token->getAttribute(self::ATTRIBUTE);
        $now = time();

        return is_int($authenticatedAt) && $authenticatedAt <= $now && $authenticatedAt >= $now - self::MAX_AGE;
    }

    private function isFullToken(?TokenInterface $token): bool
    {
        return $token !== null
            && !$token instanceof RememberMeToken
            && !$token instanceof SwitchUserToken
            && $token->getUser() instanceof UserInterface;
    }
}
