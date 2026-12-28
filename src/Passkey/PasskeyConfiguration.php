<?php

namespace Druidvav\AuthBundle\Passkey;

use InvalidArgumentException;

final readonly class PasskeyConfiguration
{
    /** @param list<string> $origins */
    public function __construct(
        public string $rpId,
        public string $rpName,
        public array $origins,
    ) {
        if (!$this->validHost($rpId) || trim($rpName) === '' || $origins === []) {
            throw new InvalidArgumentException('Invalid passkey relying party configuration.');
        }

        foreach ($origins as $origin) {
            if (!is_string($origin) || !$this->validOrigin($origin)) {
                throw new InvalidArgumentException('Invalid configured passkey origin.');
            }
        }
    }

    private function validHost(string $host): bool
    {
        return $host === 'localhost' || (
            str_contains($host, '.')
            && strtolower($host) === $host
            && !str_ends_with($host, '.')
            && filter_var($host, FILTER_VALIDATE_DOMAIN, FILTER_FLAG_HOSTNAME) !== false
            && filter_var($host, FILTER_VALIDATE_IP) === false
        );
    }

    private function validOrigin(string $origin): bool
    {
        $url = parse_url($origin);
        if (!is_array($url) || !isset($url['scheme'], $url['host'])) {
            return false;
        }

        $host = $url['host'];
        if (
            !$this->validHost($host)
            || ($host !== $this->rpId && !str_ends_with($host, '.' . $this->rpId))
        ) {
            return false;
        }

        $scheme = $url['scheme'];
        if ($scheme !== 'https' && !($scheme === 'http' && $host === 'localhost' && $this->rpId === 'localhost')) {
            return false;
        }

        $port = $url['port'] ?? null;
        if ($port !== null && ($port === 0 || $port === ($scheme === 'https' ? 443 : 80))) {
            return false;
        }

        return $origin === $scheme . '://' . $host . ($port === null ? '' : ':' . $port);
    }
}
