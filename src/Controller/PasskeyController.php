<?php

namespace Druidvav\AuthBundle\Controller;

use Druidvav\AuthBundle\Contract\AuthUserInterface;
use Druidvav\AuthBundle\Passkey\PasskeyException;
use Druidvav\AuthBundle\Passkey\PasskeyService;
use Druidvav\AuthBundle\Security\PasskeyAuthenticator;
use Druidvav\AuthBundle\Security\RecentFullAuthentication;
use LogicException;
use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\RedirectResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Exception\BadRequestHttpException;
use Symfony\Component\RateLimiter\RateLimiterFactoryInterface;
use Symfony\Component\Routing\Attribute\Route;
use Symfony\Contracts\Translation\TranslatorInterface;

final class PasskeyController extends AbstractController
{
    private const string LINK_CSRF_TOKEN_ID = 'dv_auth_passkey_link';

    public function __construct(
        private readonly PasskeyService $passkeys,
        private readonly RecentFullAuthentication $recentAuthentication,
        private readonly RateLimiterFactoryInterface $loginLimiter,
        private readonly TranslatorInterface $translator,
        private readonly string $accountRoute,
        private readonly bool $allowLinking,
    ) {
    }

    #[Route(path: '/login/passkey/options', name: 'dv_auth_passkey_login_options', methods: ['POST'])]
    public function loginOptions(Request $request): JsonResponse
    {
        $this->requireCsrf($request, PasskeyAuthenticator::CSRF_TOKEN_ID);
        $bucket = 'options:' . ($request->getClientIp() ?? 'unknown');
        if (!$this->loginLimiter->create($bucket)->consume()->isAccepted()) {
            return $this->error('passkey.error_too_many_attempts', Response::HTTP_TOO_MANY_REQUESTS);
        }

        try {
            return $this->json($this->passkeys->loginOptions($request->getSession()), headers: ['Cache-Control' => 'no-store']);
        } catch (PasskeyException) {
            return $this->error('passkey.error', Response::HTTP_BAD_REQUEST);
        }
    }

    #[Route(path: '/login/passkey/complete', name: PasskeyAuthenticator::ROUTE, methods: ['POST'])]
    public function loginComplete(): never
    {
        throw new LogicException('Intercepted by the passkey authenticator.');
    }

    #[Route(path: '/account/passkey/options', name: 'dv_auth_passkey_link_options', methods: ['POST'])]
    public function linkOptions(Request $request): JsonResponse
    {
        if (!$this->allowLinking) {
            throw $this->createNotFoundException();
        }

        $user = $this->managementUser($request, recent: true);
        $this->requireCsrf($request, self::LINK_CSRF_TOKEN_ID);

        try {
            return $this->json($this->passkeys->registrationOptions($request->getSession(), $user), headers: ['Cache-Control' => 'no-store']);
        } catch (PasskeyException) {
            return $this->error('passkey.error', Response::HTTP_BAD_REQUEST);
        }
    }

    #[Route(path: '/account/passkey/complete', name: 'dv_auth_passkey_link_complete', methods: ['POST'])]
    public function linkComplete(Request $request): JsonResponse
    {
        if (!$this->allowLinking) {
            throw $this->createNotFoundException();
        }

        $user = $this->managementUser($request, recent: true);
        $this->requireCsrf($request, self::LINK_CSRF_TOKEN_ID);
        $payload = $request->getPayload()->all();
        if (!is_array($payload['credential'] ?? null) || !is_string($payload['name'] ?? null)) {
            throw new BadRequestHttpException();
        }

        try {
            $this->passkeys->add($request->getSession(), $user, $payload['credential'], $payload['name']);
        } catch (PasskeyException) {
            return $this->error('passkey.error', Response::HTTP_BAD_REQUEST);
        }

        $this->notify('passkey.added');

        return $this->json(['redirect' => $this->generateUrl($this->accountRoute)]);
    }

    #[Route(path: '/account/passkey/{id}/rename', name: 'dv_auth_passkey_rename', requirements: ['id' => '[1-9][0-9]*'], methods: ['POST'])]
    public function rename(Request $request, int $id): RedirectResponse
    {
        $user = $this->managementUser($request);
        $this->requireCsrf($request, 'dv_auth_passkey_rename_' . $id);
        $name = $request->getPayload()->all()['name'] ?? null;
        if (!is_string($name)) {
            throw new BadRequestHttpException();
        }

        try {
            $renamed = $this->passkeys->rename($user, $id, $name);
        } catch (PasskeyException) {
            $renamed = false;
        }

        $this->notify($renamed ? 'passkey.renamed' : 'passkey.error_rename', $renamed);

        return $this->redirectToRoute($this->accountRoute, status: Response::HTTP_SEE_OTHER);
    }

    #[Route(path: '/account/passkey/{id}/remove', name: 'dv_auth_passkey_remove', requirements: ['id' => '[1-9][0-9]*'], methods: ['POST'])]
    public function remove(Request $request, int $id): RedirectResponse
    {
        $user = $this->managementUser($request, recent: true);
        $this->requireCsrf($request, 'dv_auth_passkey_remove_' . $id);

        try {
            $removed = $this->passkeys->remove($user, $id);
        } catch (PasskeyException) {
            $removed = false;
        }

        $this->notify($removed ? 'passkey.removed' : 'passkey.error_remove', $removed);

        return $this->redirectToRoute($this->accountRoute, status: Response::HTTP_SEE_OTHER);
    }

    private function managementUser(Request $request, bool $recent = false): AuthUserInterface
    {
        $user = $this->getUser();
        if (!$user instanceof AuthUserInterface || $user->getId() === null || !$user->isLoginAllowed()
            || !$this->isGranted('IS_AUTHENTICATED_FULLY') || $this->isGranted('IS_IMPERSONATOR')
            || ($recent && !$this->recentAuthentication->isRecent($request))) {
            throw $this->createAccessDeniedException();
        }

        return $user;
    }

    private function requireCsrf(Request $request, string $tokenId): void
    {
        $token = $request->getPayload()->all()['_token'] ?? null;
        if (!is_string($token) || !$this->isCsrfTokenValid($tokenId, $token)) {
            throw $this->createAccessDeniedException('Invalid CSRF token.');
        }
    }

    private function notify(string $message, bool $success = true): void
    {
        $this->addFlash($success ? 'success' : 'error', $this->translator->trans($message, [], 'auth'));
    }

    private function error(string $message, int $status): JsonResponse
    {
        return $this->json(['error' => $this->translator->trans($message, [], 'auth')], $status);
    }
}
