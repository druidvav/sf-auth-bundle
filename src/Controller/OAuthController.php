<?php

namespace Druidvav\AuthBundle\Controller;

use Druidvav\AuthBundle\Contract\AuthUserInterface;
use Druidvav\AuthBundle\Contract\AuthUserRepositoryInterface;
use Druidvav\AuthBundle\Contract\OAuthAccountStorageInterface;
use Druidvav\AuthBundle\Contract\OAuthContinuationInterface;
use Druidvav\AuthBundle\Exception\OAuthAccountException;
use Druidvav\AuthBundle\Exception\OAuthEmailMissingException;
use Druidvav\AuthBundle\Exception\OAuthEmailNotVerifiedException;
use Druidvav\AuthBundle\Exception\OAuthExternalIdMissingException;
use Druidvav\AuthBundle\Exception\OAuthLinkedToAnotherUserException;
use Druidvav\AuthBundle\OAuth\OAuthBrowserState;
use Druidvav\AuthBundle\OAuth\OAuthLogin;
use Druidvav\AuthBundle\OAuth\OAuthState;
use Druidvav\AuthBundle\Security\LoginTarget;
use Druidvav\AuthBundle\Security\ProgrammaticLogin;
use Druidvav\SimpleOauthBundle\Exception\ServiceNotFoundException;
use Druidvav\SimpleOauthBundle\Service\OAuthService;
use Exception;
use Psr\Log\LoggerInterface;
use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\HttpFoundation\RedirectResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Exception\MethodNotAllowedHttpException;
use Symfony\Component\Routing\Attribute\Route;
use Symfony\Component\Security\Core\Exception\AuthenticationException;
use Symfony\Component\Security\Core\Exception\InvalidCsrfTokenException;
use Symfony\Component\Security\Core\Exception\UserNotFoundException;
use Symfony\Component\Security\Http\Attribute\IsGranted;
use Symfony\Contracts\Translation\TranslatorInterface;

class OAuthController extends AbstractController
{
    private const array OAUTH_RESPONSE_HEADERS = ['Cache-Control' => 'no-store', 'Referrer-Policy' => 'no-referrer'];

    public function __construct(
        private readonly OAuthService $oauthService,
        private readonly OAuthBrowserState $oauthBrowserState,
        private readonly OAuthLogin $oauthLogin,
        private readonly OAuthAccountStorageInterface $accountStorage,
        private readonly AuthUserRepositoryInterface $userRepository,
        private readonly ProgrammaticLogin $programmaticLogin,
        private readonly TranslatorInterface $translator,
        private readonly LoggerInterface $logger,
        private readonly LoginTarget $loginTarget,
        private readonly string $successRoute,
        private readonly string $loginRoute = 'user-login',
        private readonly string $accountRoute = 'user-account',
        private readonly ?OAuthContinuationInterface $continuation = null,
    ) {
    }

    #[Route(path: '/oauth/{service}', name: 'user-oauth-redirect', requirements: ['service' => 'google|apple'], methods: ['GET'])]
    public function oauthRedirect(string $service, Request $request): RedirectResponse
    {
        $this->loginTarget->remember($request);
        $targetPath = $this->loginTarget->peek($request);
        $requestToken = $targetPath ? $this->continuation?->getRequestToken($targetPath) : null;

        return $this->startOAuth(
            $service,
            requestToken: $requestToken,
            targetPath: null === $requestToken ? $targetPath : null,
        );
    }

    #[Route(path: '/oauth/{service}/link', name: 'user-oauth-link', requirements: ['service' => 'google|apple'], methods: ['POST'])]
    #[IsGranted('IS_AUTHENTICATED_FULLY')]
    public function oauthLink(string $service, Request $request): RedirectResponse
    {
        $this->requireCsrf($request, 'oauth-link-' . $service);

        $user = $this->getUser();
        if (!$user instanceof AuthUserInterface || !$user->isLoginAllowed() || null === $user->getId()) {
            throw $this->createAccessDeniedException();
        }

        return $this->startOAuth($service, userId: $user->getId());
    }

    private function startOAuth(
        string $provider,
        ?int $userId = null,
        ?string $requestToken = null,
        ?string $targetPath = null,
    ): RedirectResponse {
        try {
            $service = $this->oauthService->getService($provider);
        } catch (ServiceNotFoundException) {
            throw $this->createNotFoundException();
        }

        try {
            $challenge = $this->oauthBrowserState->issue($provider, $userId, $requestToken, $targetPath);
        } catch (Exception $exception) {
            $this->logger->error('Could not issue OAuth state.', ['exception' => $exception]);
            return $this->oauthFailure($service->getTitle(), 'error_start', null === $userId ? $this->loginRoute : $this->accountRoute);
        }

        $parameters = ['state' => $challenge->state];
        if ('google' === $provider && null !== $requestToken) {
            $parameters['prompt'] = 'select_account';
        }

        $response = new RedirectResponse($service->getAuthorizationUrl($parameters), headers: self::OAUTH_RESPONSE_HEADERS);
        $response->headers->setCookie($challenge->cookie);
        return $response;
    }

    #[Route(path: '/connect/{service}', name: 'user-oauth-connect', requirements: ['service' => 'google|apple'], methods: ['GET', 'POST'])]
    public function oauthConnect(string $service, Request $request): RedirectResponse
    {
        $method = 'apple' === $service ? 'POST' : 'GET';
        if (!$request->isMethod($method)) {
            throw new MethodNotAllowedHttpException([$method]);
        }

        $oauthState = $this->oauthBrowserState->consume($request, $service);
        $response = $this->completeOAuth($service, $request, $oauthState);
        $this->oauthBrowserState->clear($request, $response);
        return $response;
    }

    #[Route(path: '/connect/apple/complete', name: 'user-oauth-link-complete', methods: ['GET'])]
    public function oauthLinkComplete(Request $request): RedirectResponse
    {
        if (!$request->isMethod('GET')) {
            throw new MethodNotAllowedHttpException(['GET']);
        }

        $oauthState = $this->oauthBrowserState->resumeLink($request, 'apple');
        $providerRequest = $request->duplicate(query: [], request: ['code' => $oauthState?->code, 'user' => $oauthState?->user]);
        $providerRequest->setMethod('POST');
        $response = $this->completeOAuth('apple', $request, $oauthState, $providerRequest);
        $this->oauthBrowserState->clear($request, $response);
        return $response;
    }

    private function completeOAuth(string $provider, Request $request, ?OAuthState $oauthState, ?Request $providerRequest = null): RedirectResponse
    {
        try {
            $service = $this->oauthService->getService($provider);
        } catch (ServiceNotFoundException) {
            throw $this->createNotFoundException();
        }

        $apple = 'apple' === $provider;
        $appleWithoutSession = $apple && $request->isMethod('POST') && !$request->hasPreviousSession();
        // An error flash on form_post could overwrite the Lax session cookie that Apple did not send.
        $flash = !$appleWithoutSession;
        $title = $service->getTitle();
        if (null === $oauthState) {
            return $this->oauthFailure($title, 'error_invalid_state', flash: $flash);
        }

        if (null !== $oauthState->userId
            && $this->isGranted('IS_AUTHENTICATED_REMEMBERED') && !$this->isGranted('IS_AUTHENTICATED_FULLY')) {
            return $this->oauthFailure($title, 'error_invalid_link', $this->accountRoute, flash: $flash);
        }

        $requestToken = $oauthState->requestToken;
        if (null !== $requestToken && !$this->continuation?->isPendingRequest($requestToken)) {
            return $this->oauthFailure($title, 'error_invalid_state', flash: $flash);
        }

        $failureRoute = null === $oauthState->userId ? $this->loginRoute : $this->accountRoute;
        $providerRequest ??= $request;
        $fields = $apple ? $providerRequest->request->all() : $providerRequest->query->all();
        $code = $fields['code'] ?? null;
        if (isset($fields['error']) || !is_string($code) || '' === $code
            || ($apple && isset($fields['user']) && !is_string($fields['user']))) {
            return $this->oauthFailure($title, 'error_no_token', $failureRoute, flash: $flash);
        }

        if ($appleWithoutSession && null !== $oauthState->userId) {
            // The top-level GET can carry the existing session before the account link is changed.
            try {
                $challenge = $this->oauthBrowserState->deferLink($provider, $oauthState, $code, $fields['user'] ?? null);
            } catch (Exception $exception) {
                $this->logger->error('Could not defer Apple account linking.', ['exception' => $exception]);
                return $this->oauthFailure($title, 'error_start', $failureRoute, flash: false);
            }

            $response = new RedirectResponse(
                $this->generateUrl('user-oauth-link-complete', ['state' => $challenge->state]),
                Response::HTTP_SEE_OTHER,
                self::OAUTH_RESPONSE_HEADERS,
            );
            $response->headers->setCookie($challenge->cookie);
            return $response;
        }

        $userToLink = null;
        if (null !== $oauthState->userId) {
            $currentUser = $this->getUser();
            $userToLink = $currentUser ?? $this->userRepository->findById($oauthState->userId);
            if (!$userToLink instanceof AuthUserInterface || $userToLink->getId() !== $oauthState->userId || !$userToLink->isLoginAllowed()) {
                return $this->oauthFailure($title, 'error_invalid_link');
            }
            if (null === $currentUser) {
                $failureRoute = $this->loginRoute;
            }
        }

        try {
            $accessToken = $service->getAccessToken($providerRequest);
            if (null === $accessToken) {
                return $this->oauthFailure($title, 'error_no_token', $failureRoute, flash: $flash);
            }
            $userInformation = $service->getUserInformation($accessToken);
        } catch (AuthenticationException) {
            return $this->oauthFailure($title, 'error_connection', $failureRoute, flash: $flash);
        } catch (Exception $exception) {
            $this->logger->error('Could not process OAuth provider response.', ['exception' => $exception]);
            return $this->oauthFailure($title, 'error_connection', $failureRoute, flash: $flash);
        }
        if (empty($userInformation)) {
            return $this->oauthFailure($title, 'error_empty_info', $failureRoute, flash: $flash);
        }

        if ($userToLink instanceof AuthUserInterface) {
            try {
                $this->oauthLogin->linkUserToOAuth($userToLink, $provider, $userInformation);
            } catch (OAuthLinkedToAnotherUserException) {
                $this->addFlash('error', $this->translator->trans('page_oauth_link.error_another_user', ['%service%' => $title], 'auth'));
                return new RedirectResponse($this->generateUrl($failureRoute), headers: self::OAUTH_RESPONSE_HEADERS);
            } catch (OAuthExternalIdMissingException) {
                return $this->oauthFailure($title, 'error_empty_id', $failureRoute);
            } catch (OAuthAccountException) {
                return $this->oauthFailure($title, route: $failureRoute);
            }

            $this->addFlash('success', $this->translator->trans('page_oauth_link.message_success', ['%service%' => $title], 'auth'));
            return new RedirectResponse($this->generateUrl($failureRoute), headers: self::OAUTH_RESPONSE_HEADERS);
        }

        try {
            $user = $this->oauthLogin->loadUserByOAuth($provider, $userInformation, $this->translator->getLocale());
        } catch (OAuthEmailNotVerifiedException) {
            return $this->oauthFailure($title, 'error_email_not_verified', flash: $flash);
        } catch (OAuthEmailMissingException) {
            return $this->oauthFailure($title, 'error_reg_without_email', flash: $flash);
        } catch (OAuthExternalIdMissingException) {
            return $this->oauthFailure($title, 'error_empty_id', flash: $flash);
        } catch (OAuthAccountException) {
            return $this->oauthFailure($title, flash: $flash);
        }

        if (!$user instanceof AuthUserInterface || !$user->isLoginAllowed() || null === $user->getId()) {
            return $this->oauthFailure($title, 'error_no_user', flash: $flash);
        }

        try {
            $this->programmaticLogin->authenticate($user, rememberMe: true, migrateSession: true);
        } catch (UserNotFoundException) {
            return $this->oauthFailure($title, 'error_no_user', flash: $flash);
        }

        $sessionTarget = $this->loginTarget->consume($request);
        $targetPath = $this->loginTarget->validate($request, $oauthState->targetPath) ?? $sessionTarget;
        if ($this->continuation !== null) {
            $targetPath = $this->loginTarget->validate(
                $request,
                $this->continuation->getTargetPath($request, $targetPath, $requestToken),
                allowAbsolute: true,
            );
        }

        return new RedirectResponse($targetPath ?? $this->generateUrl($this->successRoute), headers: self::OAUTH_RESPONSE_HEADERS);
    }

    private function oauthFailure(string $service, ?string $reason = null, ?string $route = null, bool $flash = true): RedirectResponse
    {
        if ($flash) {
            $message = $this->translator->trans('page_oauth_link.error', ['%service%' => $service], 'auth');
            if (null !== $reason) {
                $message .= ' ' . $this->translator->trans('page_oauth_link.' . $reason, [], 'auth');
            }
            $this->addFlash('error', $message);
        }
        return new RedirectResponse($this->generateUrl($route ?? $this->loginRoute), headers: self::OAUTH_RESPONSE_HEADERS);
    }

    #[Route(path: '/unlink/{id}', name: 'user-oauth-unlink', requirements: ['id' => '\d+'], methods: ['POST'])]
    #[IsGranted('IS_AUTHENTICATED_FULLY')]
    public function removeOAuthLink(string $id, Request $request): RedirectResponse
    {
        $this->requireCsrf($request, 'oauth-unlink-' . $id);

        $user = $this->getUser();
        if (!$user instanceof AuthUserInterface || !$user->isLoginAllowed() || null === $user->getId()
            || !$this->accountStorage->removeLink($user, $id)) {
            throw $this->createNotFoundException();
        }

        $this->addFlash('success', $this->translator->trans('page_oauth_link.message_removed', [], 'auth'));
        return $this->redirectToRoute($this->accountRoute);
    }

    private function requireCsrf(Request $request, string $tokenId): void
    {
        $token = $request->getPayload()->all()['_token'] ?? null;
        if (!is_string($token) || !$this->isCsrfTokenValid($tokenId, $token)) {
            throw new InvalidCsrfTokenException('Invalid CSRF token.');
        }
    }
}
