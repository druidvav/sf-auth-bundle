<?php

namespace Druidvav\AuthBundle\Security;

use Druidvav\AuthBundle\Passkey\PasskeyException;
use Druidvav\AuthBundle\Passkey\PasskeyService;
use Symfony\Component\HttpFoundation\Exception\JsonException;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\RateLimiter\RateLimiterFactoryInterface;
use Symfony\Component\Security\Core\Authentication\Token\TokenInterface;
use Symfony\Component\Security\Core\Exception\AuthenticationException;
use Symfony\Component\Security\Core\Exception\BadCredentialsException;
use Symfony\Component\Security\Core\Exception\InvalidCsrfTokenException;
use Symfony\Component\Security\Core\Exception\TooManyLoginAttemptsAuthenticationException;
use Symfony\Component\Security\Csrf\CsrfToken;
use Symfony\Component\Security\Csrf\CsrfTokenManagerInterface;
use Symfony\Component\Security\Http\Authenticator\AbstractAuthenticator;
use Symfony\Component\Security\Http\Authenticator\InteractiveAuthenticatorInterface;
use Symfony\Component\Security\Http\Authenticator\Passport\Badge\CsrfTokenBadge;
use Symfony\Component\Security\Http\Authenticator\Passport\Badge\RememberMeBadge;
use Symfony\Component\Security\Http\Authenticator\Passport\Badge\UserBadge;
use Symfony\Component\Security\Http\Authenticator\Passport\Passport;
use Symfony\Component\Security\Http\Authenticator\Passport\SelfValidatingPassport;
use Symfony\Contracts\Translation\TranslatorInterface;

final class PasskeyAuthenticator extends AbstractAuthenticator implements InteractiveAuthenticatorInterface
{
    public const string ROUTE = 'dv_auth_passkey_login_complete';
    public const string CSRF_TOKEN_ID = 'dv_auth_passkey_login';

    public function __construct(
        private readonly PasskeyService $passkeys,
        private readonly CsrfTokenManagerInterface $csrfTokenManager,
        private readonly RateLimiterFactoryInterface $loginLimiter,
        private readonly LoginSuccessHandler $successHandler,
        private readonly TranslatorInterface $translator,
    ) {
    }

    public function supports(Request $request): bool
    {
        return $request->isMethod(Request::METHOD_POST) && self::ROUTE === $request->attributes->get('_route');
    }

    public function isInteractive(): bool
    {
        return true;
    }

    public function authenticate(Request $request): Passport
    {
        if (!$this->loginLimiter->create('complete:' . ($request->getClientIp() ?? 'unknown'))->consume()->isAccepted()) {
            throw new TooManyLoginAttemptsAuthenticationException();
        }

        try {
            $payload = $request->toArray();
        } catch (JsonException $exception) {
            throw new BadCredentialsException('Invalid passkey payload.', 0, $exception);
        }

        $csrf = $payload['_token'] ?? null;
        if (!is_string($csrf) || !$request->hasSession()
            || !$this->csrfTokenManager->isTokenValid(new CsrfToken(self::CSRF_TOKEN_ID, $csrf))) {
            throw new InvalidCsrfTokenException();
        }

        $credential = $payload['credential'] ?? null;
        if (!is_array($credential)) {
            throw new BadCredentialsException();
        }

        try {
            $user = $this->passkeys->login($request->getSession(), $credential);
        } catch (PasskeyException $exception) {
            throw new BadCredentialsException('Invalid passkey.', 0, $exception);
        }

        $target = $payload['_target_path'] ?? null;
        if (is_string($target)) {
            $request->request->set('_target_path', $target);
        }

        $csrfBadge = new CsrfTokenBadge(self::CSRF_TOKEN_ID, $csrf);
        $csrfBadge->markResolved();
        $remember = ($payload['remember_me'] ?? false) === true;
        $rememberMeBadge = new RememberMeBadge(['_remember_me' => $remember]);
        if ($remember) {
            $rememberMeBadge->enable();
        }

        return new SelfValidatingPassport(
            new UserBadge($user->getUserIdentifier(), static fn () => $user),
            [$csrfBadge, $rememberMeBadge],
        );
    }

    public function onAuthenticationSuccess(Request $request, TokenInterface $token, string $firewallName): JsonResponse
    {
        $redirect = $this->successHandler->onAuthenticationSuccess($request, $token);

        return new JsonResponse(['redirect' => $redirect->getTargetUrl()], headers: ['Cache-Control' => 'no-store']);
    }

    public function onAuthenticationFailure(Request $request, AuthenticationException $exception): JsonResponse
    {
        $status = match (true) {
            $exception instanceof InvalidCsrfTokenException => 403,
            $exception instanceof TooManyLoginAttemptsAuthenticationException => 429,
            default => 401,
        };
        $message = $status === 401 ? new BadCredentialsException() : $exception;

        return new JsonResponse(
            ['error' => $this->translator->trans($message->getMessageKey(), $message->getMessageData(), 'security')],
            $status,
            ['Cache-Control' => 'no-store'],
        );
    }
}
