<?php

namespace Druidvav\AuthBundle\Security;

use Symfony\Component\HttpFoundation\RedirectResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\Routing\Generator\UrlGeneratorInterface;
use Symfony\Component\Security\Core\Authentication\Token\TokenInterface;
use Symfony\Component\Security\Http\Authentication\AuthenticationSuccessHandlerInterface;

final readonly class LoginSuccessHandler implements AuthenticationSuccessHandlerInterface
{
    public function __construct(
        private LoginTarget $loginTarget,
        private UrlGeneratorInterface $urlGenerator,
        private string $defaultSuccessRoute,
    ) {}

    public function onAuthenticationSuccess(Request $request, TokenInterface $token): RedirectResponse
    {
        $target = $this->loginTarget->validate(
            $request,
            $request->query->all()['_target_path'] ?? $request->request->all()['_target_path'] ?? null,
        );
        $savedTarget = $this->loginTarget->consume($request);

        return new RedirectResponse($target ?? $savedTarget ?? $this->urlGenerator->generate($this->defaultSuccessRoute));
    }
}
