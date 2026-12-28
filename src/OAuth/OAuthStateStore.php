<?php

namespace Druidvav\AuthBundle\OAuth;

use DateTimeImmutable;
use Exception;
use InvalidArgumentException;
use Psr\Cache\CacheItemPoolInterface;
use RuntimeException;
use Symfony\Component\Lock\LockFactory;

final readonly class OAuthStateStore
{
    public const int TTL = 600;
    private const int LINK_CONTINUATION_TTL = 60;

    public function __construct(
        private CacheItemPoolInterface $cache,
        private LockFactory $locks,
    ) {}

    public function issue(
        string $provider,
        #[\SensitiveParameter] string $browserSecret,
        ?int $userId = null,
        #[\SensitiveParameter] ?string $requestToken = null,
        #[\SensitiveParameter] ?string $targetPath = null,
    ): string {
        if (
            !$this->validBinding($provider, $browserSecret)
            || !$this->validPurpose($userId, $requestToken, $targetPath)
        ) {
            throw new InvalidArgumentException('Invalid OAuth state parameters.');
        }

        return $this->issueState($provider, $browserSecret, [
            'userId' => $userId,
            'requestToken' => $requestToken,
            'targetPath' => $targetPath,
        ]);
    }

    /** @return array{string, int} State and expiry of the continuation. */
    public function deferLink(
        string $provider,
        #[\SensitiveParameter] string $browserSecret,
        #[\SensitiveParameter] OAuthState $source,
        #[\SensitiveParameter] string $code,
        #[\SensitiveParameter] ?string $user,
    ): array {
        $linkSource = $source->linkSourceFor($provider);
        if (
            $source->userId === null
            || $linkSource === null
            || !$this->validBinding($provider, $browserSecret)
            || !$this->validContinuation($code, $user)
        ) {
            throw new InvalidArgumentException('Invalid OAuth link continuation.');
        }

        [$previousKey, $sourceExpiresAt] = $linkSource;
        $expiresAt = min($sourceExpiresAt, time() + self::LINK_CONTINUATION_TTL);
        $state = $this->issueState($provider, $browserSecret, [
            'userId' => $source->userId,
            'requestToken' => null,
            'code' => $code,
            'user' => $user,
        ], $previousKey, $expiresAt);

        return [$state, $expiresAt];
    }

    public function consume(
        #[\SensitiveParameter] string $state,
        string $provider,
        #[\SensitiveParameter] string $browserSecret,
        bool $allowLinkContinuation = false,
    ): ?OAuthState {
        return $this->consumeState($state, $provider, $browserSecret, continuation: false, allowLinkContinuation: $allowLinkContinuation);
    }

    public function resumeLink(
        #[\SensitiveParameter] string $state,
        string $provider,
        #[\SensitiveParameter] string $browserSecret,
    ): ?OAuthState {
        return $this->consumeState($state, $provider, $browserSecret, continuation: true);
    }

    private function issueState(
        string $provider,
        #[\SensitiveParameter] string $browserSecret,
        #[\SensitiveParameter] array $data,
        ?string $previousKey = null,
        ?int $expiresAt = null,
    ): string {
        $state = bin2hex(random_bytes(32));
        $key = $this->stateKey($state);
        $expiresAt ??= time() + self::TTL;
        $record = [
            'provider' => $provider,
            'browserDigest' => hash('sha256', $browserSecret),
            'expiresAt' => $expiresAt,
        ] + $data;

        if ($record['userId'] === null) {
            $this->save($key, $record, $expiresAt);

            return $state;
        }

        $latestKey = $this->latestLinkKey($record['userId']);
        $lock = $this->locks->createLock($latestKey, autoRelease: false);
        if (!$lock->acquire()) {
            throw new RuntimeException('Could not lock OAuth link state.');
        }

        try {
            if ($previousKey !== null) {
                $latest = $this->cache->getItem($latestKey);
                if ($expiresAt <= time() || !$latest->isHit() || $latest->get() !== $previousKey) {
                    throw new RuntimeException('OAuth link state was superseded or expired.');
                }
            }

            // Publish the new link only after its state is saved.
            $this->save($key, $record, $expiresAt);
            $this->save($latestKey, $key, $expiresAt);
        } finally {
            $lock->release();
        }

        return $state;
    }

    private function consumeState(
        #[\SensitiveParameter] string $state,
        string $provider,
        #[\SensitiveParameter] string $browserSecret,
        bool $continuation,
        bool $allowLinkContinuation = false,
    ): ?OAuthState {
        if (!preg_match('/\A[a-f0-9]{64}\z/', $state) || !$this->validBinding($provider, $browserSecret)) {
            return null;
        }

        $key = $this->stateKey($state);

        try {
            $lock = $this->locks->createLock($key, autoRelease: false);
            if (!$lock->acquire()) {
                return null;
            }

            try {
                $item = $this->cache->getItem($key);
                $record = $item->isHit() ? $item->get() : null;
                if (
                    !is_array($record)
                    || ($record['provider'] ?? null) !== $provider
                    || !is_string($record['browserDigest'] ?? null)
                    || !hash_equals($record['browserDigest'], hash('sha256', $browserSecret))
                    || !is_int($record['expiresAt'] ?? null)
                    || $record['expiresAt'] <= time()
                    || !array_key_exists('userId', $record)
                    || !array_key_exists('requestToken', $record)
                    || !$this->validPurpose($record['userId'], $record['requestToken'], $record['targetPath'] ?? null)
                    || array_key_exists('code', $record) !== $continuation
                    || ($continuation && ($record['userId'] === null || !$this->validContinuation($record['code'], $record['user'] ?? null)))
                ) {
                    return null;
                }

                if ($record['userId'] === null) {
                    if (!$this->cache->deleteItem($key) || $lock->isExpired()) {
                        return null;
                    }
                } elseif (!$this->consumeLatestLink($key, $record['userId'], $record['expiresAt']) || $lock->isExpired()) {
                    return null;
                }

                return new OAuthState(
                    $record['userId'],
                    $record['requestToken'],
                    code: $record['code'] ?? null,
                    user: $continuation ? ($record['user'] ?? null) : null,
                    linkKey: $allowLinkContinuation && $record['userId'] !== null ? $key : null,
                    linkProvider: $provider,
                    linkExpiresAt: $record['expiresAt'],
                    targetPath: $record['targetPath'] ?? null,
                );
            } finally {
                $lock->release();
            }
        } catch (Exception) {
            return null;
        }
    }

    private function consumeLatestLink(string $key, int $userId, int $expiresAt): bool
    {
        $latestKey = $this->latestLinkKey($userId);
        $lock = $this->locks->createLock($latestKey, autoRelease: false);
        if (!$lock->acquire()) {
            return false;
        }

        try {
            $latest = $this->cache->getItem($latestKey);

            return $latest->isHit()
                && $latest->get() === $key
                && $expiresAt > time()
                && $this->cache->deleteItem($key)
                && !$lock->isExpired();
        } finally {
            $lock->release();
        }
    }

    private function validBinding(string $provider, #[\SensitiveParameter] string $browserSecret): bool
    {
        return preg_match('/\A[A-Za-z0-9][A-Za-z0-9_-]{0,63}\z/', $provider) === 1
            && preg_match('/\A[A-Za-z0-9_-]{43,128}\z/', $browserSecret) === 1;
    }

    private function validPurpose(
        mixed $userId,
        #[\SensitiveParameter] mixed $requestToken,
        #[\SensitiveParameter] mixed $targetPath,
    ): bool {
        if ($userId !== null) {
            return is_int($userId) && $userId > 0 && $requestToken === null && $targetPath === null;
        }

        if ($requestToken !== null) {
            return $targetPath === null && is_string($requestToken) && preg_match('/\A[!-~]{1,1024}\z/', $requestToken) === 1;
        }

        return $targetPath === null || (is_string($targetPath) && strlen($targetPath) <= 2048 && str_starts_with($targetPath, '/'));
    }

    private function validContinuation(#[\SensitiveParameter] mixed $code, #[\SensitiveParameter] mixed $user): bool
    {
        return is_string($code) && preg_match('/\A[!-~]{1,4096}\z/', $code) === 1
            && ($user === null || is_string($user));
    }

    private function stateKey(#[\SensitiveParameter] string $state): string
    {
        return hash('sha256', 'dv_auth.oauth_state.' . $state);
    }

    private function latestLinkKey(int $userId): string
    {
        return hash('sha256', 'dv_auth.oauth_link.' . $userId);
    }

    private function save(string $key, #[\SensitiveParameter] mixed $value, int $expiresAt): void
    {
        $item = $this->cache->getItem($key)->set($value)->expiresAt(DateTimeImmutable::createFromTimestamp($expiresAt));
        if (!$this->cache->save($item)) {
            throw new RuntimeException('Could not save OAuth state.');
        }
    }
}
