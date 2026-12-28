<?php

namespace Druidvav\AuthBundle\OAuth;

use Symfony\Component\HttpFoundation\Cookie;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;

final readonly class OAuthBrowserState
{
    private const string COOKIE_PREFIX = '__Host-dv-auth-oauth-';

    public function __construct(private OAuthStateStore $states) {}

    public function issue(
        string $provider,
        ?int $userId = null,
        #[\SensitiveParameter] ?string $requestToken = null,
        #[\SensitiveParameter] ?string $targetPath = null,
    ): OAuthChallenge {
        $secret = bin2hex(random_bytes(32));
        $state = $this->states->issue($provider, $secret, $userId, $requestToken, $targetPath);

        return $this->challenge($state, $secret, time() + OAuthStateStore::TTL);
    }

    public function deferLink(
        string $provider,
        #[\SensitiveParameter] OAuthState $state,
        #[\SensitiveParameter] string $code,
        #[\SensitiveParameter] ?string $user,
    ): OAuthChallenge {
        $secret = bin2hex(random_bytes(32));
        [$continuation, $expiresAt] = $this->states->deferLink($provider, $secret, $state, $code, $user);

        return $this->challenge($continuation, $secret, $expiresAt);
    }

    public function consume(Request $request, string $provider): ?OAuthState
    {
        return $this->consumeCallback($request, $provider, continuation: false);
    }

    public function resumeLink(Request $request, string $provider): ?OAuthState
    {
        if ($request->getRealMethod() !== 'GET') {
            return null;
        }

        return $this->consumeCallback($request, $provider, continuation: true);
    }

    private function challenge(string $state, #[\SensitiveParameter] string $secret, int $expiresAt): OAuthChallenge
    {
        return new OAuthChallenge($state, new Cookie(
            self::COOKIE_PREFIX . $state,
            $secret,
            $expiresAt,
            path: '/',
            secure: true,
            httpOnly: true,
            sameSite: Cookie::SAMESITE_NONE,
        ));
    }

    private function consumeCallback(Request $request, string $provider, bool $continuation): ?OAuthState
    {
        $state = $this->callbackState($request);
        if ($state === null) {
            return null;
        }

        $secret = $request->cookies->all()[self::COOKIE_PREFIX . $state] ?? null;
        if (!is_string($secret)) {
            return null;
        }

        return $continuation
            ? $this->states->resumeLink($state, $provider, $secret)
            : $this->states->consume($state, $provider, $secret, allowLinkContinuation: $request->getRealMethod() === 'POST');
    }

    public function clear(Request $request, Response $response): void
    {
        $state = $this->callbackState($request);
        if ($state === null || !$request->cookies->has(self::COOKIE_PREFIX . $state)) {
            return;
        }

        $response->headers->clearCookie(
            self::COOKIE_PREFIX . $state,
            path: '/',
            secure: true,
            httpOnly: true,
            sameSite: Cookie::SAMESITE_NONE,
        );
    }

    private function callbackState(Request $request): ?string
    {
        $state = match ($request->getRealMethod()) {
            'GET' => $request->query->all()['state'] ?? null,
            'POST' => $request->request->all()['state'] ?? null,
            default => null,
        };

        return is_string($state) && preg_match('/\A[a-f0-9]{64}\z/', $state) === 1 ? $state : null;
    }
}
