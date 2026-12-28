<?php

namespace Druidvav\AuthBundle\Security;

use Druidvav\AuthBundle\Contract\BadgeProviderInterface;
use SensitiveParameter;
use SensitiveParameterValue;
use Symfony\Bundle\SecurityBundle\Security;
use Symfony\Component\HttpFoundation\RedirectResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpFoundation\Session\FlashBagAwareSessionInterface;
use Symfony\Component\HttpKernel\Profiler\Profiler;
use Symfony\Component\RateLimiter\RateLimiterFactoryInterface;
use Symfony\Component\Routing\Generator\UrlGeneratorInterface;
use Symfony\Component\Security\Core\Authentication\Token\RememberMeToken;
use Symfony\Component\Security\Core\Authentication\Token\TokenInterface;
use Symfony\Component\Security\Core\Exception\AuthenticationException;
use Symfony\Component\Security\Core\Exception\BadCredentialsException;
use Symfony\Component\Security\Core\Exception\InvalidCsrfTokenException;
use Symfony\Component\Security\Core\Exception\TooManyLoginAttemptsAuthenticationException;
use Symfony\Component\Security\Core\User\UserInterface;
use Symfony\Component\Security\Http\Authenticator\AbstractAuthenticator;
use Symfony\Component\Security\Http\Authenticator\InteractiveAuthenticatorInterface;
use Symfony\Component\Security\Http\Authenticator\Passport\Badge\CsrfTokenBadge;
use Symfony\Component\Security\Http\Authenticator\Passport\Badge\UserBadge;
use Symfony\Component\Security\Http\Authenticator\Passport\Passport;
use Symfony\Component\Security\Http\Authenticator\Passport\SelfValidatingPassport;

final class BadgeAuthenticator extends AbstractAuthenticator implements InteractiveAuthenticatorInterface
{
    public const string ROUTE = 'user-login-badge';
    public const string CSRF_TOKEN_ID = 'badge-authenticate';
    public const string TOKEN_HASH = 'dv_auth_badge_hash';

    public function __construct(
        private readonly BadgeProviderInterface $provider,
        private readonly RateLimiterFactoryInterface $limiter,
        private readonly LoginTarget $loginTarget,
        private readonly Security $security,
        private readonly UrlGeneratorInterface $router,
        private readonly string $successRoute,
        private readonly ?Profiler $profiler = null,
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
        $this->profiler?->disable();
        $value = $request->request->all()['_badge'] ?? null;
        $request->request->remove('_badge');

        if ($this->security->getUser() !== null) {
            throw new BadCredentialsException();
        }

        if (!$this->limiter->create($request->getClientIp() ?? 'unknown')->consume()->isAccepted()) {
            throw new TooManyLoginAttemptsAuthenticationException();
        }

        $csrf = $request->request->all()['_csrf_token'] ?? null;
        if (!$request->hasSession() || !is_string($csrf) || $csrf === '') {
            throw new InvalidCsrfTokenException();
        }

        $code = $this->extractCode($value);
        $hash = hash('sha256', $code);
        $credential = new SensitiveParameterValue($code);
        $csrfBadge = new CsrfTokenBadge(self::CSRF_TOKEN_ID, $csrf);
        $passport = new SelfValidatingPassport(
            new UserBadge($hash, function () use ($credential, $csrfBadge): UserInterface {
                if (!$csrfBadge->isResolved()) {
                    throw new InvalidCsrfTokenException();
                }

                return $this->provider->findUserByBadge($credential->getValue()) ?? throw new BadCredentialsException();
            }),
            [$csrfBadge],
        );
        $passport->setAttribute(self::TOKEN_HASH, $hash);

        return $passport;
    }

    public function createToken(Passport $passport, string $firewallName): TokenInterface
    {
        $token = new RememberMeToken($passport->getUser(), $firewallName);
        $token->setAttribute(self::TOKEN_HASH, $passport->getAttribute(self::TOKEN_HASH));

        return $token;
    }

    public function onAuthenticationSuccess(Request $request, TokenInterface $token, string $firewallName): Response
    {
        $target = $this->loginTarget->validate($request, $request->request->all()['_target_path'] ?? null);
        $savedTarget = $this->loginTarget->consume($request);

        return $this->redirect($target ?? $savedTarget ?? $this->router->generate($this->successRoute));
    }

    public function onAuthenticationFailure(Request $request, AuthenticationException $exception): Response
    {
        if ($this->security->getUser() !== null) {
            return $this->redirect($this->router->generate($this->successRoute));
        }

        if ($request->hasSession() && ($session = $request->getSession()) instanceof FlashBagAwareSessionInterface) {
            $message = $exception instanceof TooManyLoginAttemptsAuthenticationException
                ? 'badge.too_many_attempts'
                : 'badge.invalid';
            $session->getFlashBag()->add('badge_error', $message);
        }

        return $this->redirect($this->router->generate('user-login'));
    }

    private function extractCode(#[SensitiveParameter] mixed $value): string
    {
        if (!is_string($value) || $value === '' || preg_match('/[\x00-\x1F\x7F]/', $value)) {
            throw new BadCredentialsException();
        }

        $url = parse_url($value);
        if (isset($url['host'], $url['fragment'])
            && in_array(strtolower($url['scheme'] ?? ''), ['http', 'https'], true)
            && str_starts_with($url['fragment'], 'badge=')
        ) {
            $fragment = substr($url['fragment'], strlen('badge='));
            if (preg_match('/%(?![0-9a-f]{2})/i', $fragment)) {
                throw new BadCredentialsException();
            }

            $value = rawurldecode($fragment);
            if ($value === '' || preg_match('/[\x00-\x1F\x7F]/', $value)) {
                throw new BadCredentialsException();
            }
        }

        return $value;
    }

    private function redirect(string $target): RedirectResponse
    {
        [$path, $fragment] = array_pad(explode('#', $target, 2), 2, '');
        $target = $path . '#' . (str_starts_with($fragment, 'badge=') ? '' : $fragment);

        return new RedirectResponse($target, Response::HTTP_SEE_OTHER, ['Cache-Control' => 'no-store']);
    }
}
