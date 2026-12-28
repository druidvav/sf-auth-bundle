<?php

namespace Druidvav\AuthBundle\Security;

use Symfony\Component\HttpFoundation\Request;

final readonly class LoginTarget
{
    private string $sessionKey;

    public function __construct(
        string $firewallName = 'main',
        private array $excludedPaths = [
            '/login', '/logout', '/login_check', '/check', '/switch-account',
            '/user/login', '/user/logout', '/user/check', '/user/switch-account',
        ],
    ) {
        $this->sessionKey = '_security.' . $firewallName . '.target_path';
    }

    public function remember(Request $request): void
    {
        $target = $this->validate($request, $request->query->all()['_target_path'] ?? null);
        if (null !== $target && $request->hasSession()) {
            $request->getSession()->set($this->sessionKey, $target);
        }
    }

    public function peek(Request $request): ?string
    {
        if (!$request->hasSession()) {
            return null;
        }

        $target = $request->getSession()->get($this->sessionKey);

        return $this->validate($request, $target, allowAbsolute: true);
    }

    public function consume(Request $request): ?string
    {
        if (!$request->hasSession()) {
            return null;
        }

        $target = $request->getSession()->remove($this->sessionKey);

        return $this->validate($request, $target, allowAbsolute: true);
    }

    public function validate(Request $request, mixed $target, bool $allowAbsolute = false): ?string
    {
        if (!is_string($target) || '' === $target || strlen($target) > 2048) {
            return null;
        }

        if (str_contains($target, '\\') || preg_match('/[\x00-\x1F\x7F]/', $target)) {
            return null;
        }

        $parts = parse_url($target);
        if (false === $parts || isset($parts['user']) || isset($parts['pass'])) {
            return null;
        }

        if (isset($parts['scheme']) || isset($parts['host'])) {
            $scheme = strtolower($parts['scheme'] ?? '');
            $port = $parts['port'] ?? ('https' === $scheme ? 443 : 80);
            if (!$allowAbsolute || $scheme !== $request->getScheme() || $port !== (int) $request->getPort()
                || strtolower($parts['host'] ?? '') !== $request->getHost()) {
                return null;
            }

            $target = $parts['path'] ?? '/';
            if (isset($parts['query'])) {
                $target .= '?' . $parts['query'];
            }
            if (isset($parts['fragment'])) {
                $target .= '#' . $parts['fragment'];
            }
        } elseif (!str_starts_with($target, '/')) {
            return null;
        }

        $decoded = $target;
        $baseUrl = $request->getBaseUrl();
        do {
            $path = substr($decoded, 0, strcspn($decoded, '?#'));
            if (str_contains($decoded, '\\') || preg_match('/[\x00-\x1F\x7F]/', $decoded)
                || !str_starts_with($path, '/') || str_starts_with($path, '//')
                || preg_match('~/(?:\.|\.\.)(?:/|$)~', $path)) {
                return null;
            }

            $path = preg_replace('~/+~', '/', $path);
            if ('' !== $baseUrl && str_starts_with($path, $baseUrl . '/')) {
                $path = substr($path, strlen($baseUrl));
            }

            $unlocalizedPath = preg_replace('~^/[a-z]{2,3}(?:[-_][a-zA-Z0-9]{2,8})*(?=/)~', '', $path);
            foreach ($this->excludedPaths as $excludedPath) {
                if (str_starts_with($path . '/', $excludedPath . '/')
                    || str_starts_with($unlocalizedPath . '/', $excludedPath . '/')) {
                    return null;
                }
            }

            $previous = $decoded;
            $decoded = rawurldecode($decoded);
        } while ($decoded !== $previous);

        if (isset($parts['query'])) {
            parse_str($parts['query'], $query);
            if (array_key_exists('_switch_user', $query)) {
                return null;
            }
        }

        return $target;
    }
}
