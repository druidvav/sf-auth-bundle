<?php

namespace Druidvav\AuthBundle\Controller;

use Druidvav\AuthBundle\OAuth\OAuthProviders;
use Druidvav\AuthBundle\Security\LoginTarget;
use Druidvav\PageMetadataBundle\PageMetadata;
use LogicException;
use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Bundle\SecurityBundle\Security;
use Symfony\Component\HttpFoundation\RedirectResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Routing\Attribute\Route;
use Symfony\Component\Security\Http\Authentication\AuthenticationUtils;
use Symfony\Contracts\Translation\TranslatorInterface;

final class LoginController extends AbstractController
{
    public function __construct(
        private readonly LoginTarget $loginTarget,
        private readonly AuthenticationUtils $authenticationUtils,
        private readonly Security $security,
        private readonly TranslatorInterface $translator,
        private readonly string $successRoute,
        private readonly ?PageMetadata $pageMetadata = null,
        private readonly OAuthProviders $oauthProviders = new OAuthProviders(),
        private readonly bool $passkeyLogin = false,
        private readonly bool $registrationEnabled = true,
        private readonly bool $emailEnabled = true,
    ) {
    }

    #[Route(path: '/login', name: 'user-login', methods: ['GET'])]
    public function login(Request $request): Response
    {
        $this->loginTarget->remember($request);
        if ($this->security->isGranted('IS_AUTHENTICATED_FULLY')) {
            $target = $this->loginTarget->consume($request);

            return $target === null ? $this->redirectToRoute($this->successRoute) : $this->redirect($target);
        }

        $this->pageMetadata?->addTitle($this->translator->trans('page_login.page_title', [], 'auth'));

        return $this->render('@DvAuth/auth/login.html.twig', [
            'error' => $this->authenticationUtils->getLastAuthenticationError(),
            'last_username' => $this->authenticationUtils->getLastUsername(),
            'remembered' => $this->security->isGranted('IS_AUTHENTICATED_REMEMBERED'),
            'oauth_providers' => $this->oauthProviders->names(),
            'passkey_login' => $this->passkeyLogin,
            'registration_enabled' => $this->emailEnabled && $this->registrationEnabled,
            'email_enabled' => $this->emailEnabled,
        ]);
    }

    #[Route(path: '/check', name: 'user-login-check', methods: ['POST'])]
    public function securityCheck(): RedirectResponse
    {
        throw new LogicException('Intercepted by firewall.');
    }

    #[Route(path: '/logout', name: 'user-logout')]
    public function logout(): RedirectResponse
    {
        throw new LogicException('Intercepted by firewall.');
    }

    #[Route(path: '/switch-account', name: 'user-switch-account', methods: ['POST'])]
    public function switchAccount(Request $request): Response
    {
        $token = $request->getPayload()->all()['_token'] ?? null;
        if (!is_string($token) || !$this->isCsrfTokenValid('switch-account', $token)) {
            throw $this->createAccessDeniedException('Invalid CSRF token.');
        }
        if (!$this->security->isGranted('IS_AUTHENTICATED_REMEMBERED')) {
            throw $this->createAccessDeniedException();
        }

        $target = $this->loginTarget->peek($request);
        $loginUrl = $this->generateUrl('user-login', $target === null ? [] : ['_target_path' => $target]);
        $response = $this->security->logout(false);

        if ($response instanceof RedirectResponse) {
            return $response->setTargetUrl($loginUrl);
        }

        return new RedirectResponse($loginUrl, headers: $response?->headers->all() ?? []);
    }
}
