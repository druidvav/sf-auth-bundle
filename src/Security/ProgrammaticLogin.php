<?php
namespace Druidvav\AuthBundle\Security;

use Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorageInterface;
use Symfony\Component\Security\Core\Authentication\Token\UsernamePasswordToken;
use Symfony\Component\Security\Core\Exception\DisabledException;
use Symfony\Component\Security\Core\Exception\UserNotFoundException;
use Symfony\Component\Security\Core\User\UserCheckerInterface;
use Symfony\Component\Security\Core\User\UserInterface;
use Symfony\Component\Security\Http\RememberMe\RememberMeHandlerInterface;

final readonly class ProgrammaticLogin
{
    public function __construct(
        private TokenStorageInterface $tokenStorage,
        private RememberMeHandlerInterface $rememberMeHandler,
        private UserCheckerInterface $userChecker,
        private string $firewallName,
    ) {}

    /**
     * Signs in a user after the caller has verified their identity.
     *
     * @throws UserNotFoundException
     */
    public function authenticate(UserInterface $user, bool $rememberMe = false): void
    {
        try {
            $this->userChecker->checkPreAuth($user);
        } catch (DisabledException) {
            throw new UserNotFoundException('Cannot authenticate disabled user');
        }

        $token = new UsernamePasswordToken($user, $this->firewallName, $user->getRoles());
        $this->tokenStorage->setToken($token);
        if ($rememberMe) {
            $this->rememberMeHandler->createRememberMeCookie($user);
        }
    }
}
