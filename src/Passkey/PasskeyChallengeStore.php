<?php

namespace Druidvav\AuthBundle\Passkey;

use Exception;
use Psr\Cache\CacheItemPoolInterface;
use Symfony\Component\HttpFoundation\Session\SessionInterface;
use Symfony\Component\Lock\LockFactory;
use Webauthn\PublicKeyCredentialCreationOptions;
use Webauthn\PublicKeyCredentialRequestOptions;

final readonly class PasskeyChallengeStore
{
    public const int TTL = 300;

    public function __construct(
        private CacheItemPoolInterface $cache,
        private LockFactory $locks,
        private PasskeyConfiguration $configuration,
    ) {
    }

    public function issue(
        SessionInterface $session,
        PublicKeyCredentialCreationOptions|PublicKeyCredentialRequestOptions $options,
        string $purpose,
        ?int $userId = null,
        ?string $signupEmail = null,
    ): void {
        try {
            $key = $this->key($options->challenge);
            $item = $this->cache->getItem($key)->set(new PasskeyChallenge(
                $options,
                $purpose,
                $this->sessionDigest($session),
                $userId,
                $signupEmail,
                time() + self::TTL,
            ))->expiresAfter(self::TTL);
            if (!$this->cache->save($item)) {
                throw new PasskeyException('Could not issue a passkey challenge.');
            }
        } catch (Exception $exception) {
            throw new PasskeyException('Could not issue a passkey challenge.', previous: $exception);
        }
    }

    public function consume(
        SessionInterface $session,
        string $challenge,
        string $purpose,
        ?int $userId = null,
        ?string $signupEmail = null,
    ): PasskeyChallenge {
        if (strlen($challenge) !== 32) {
            throw new PasskeyException('Invalid passkey challenge.');
        }

        try {
            $key = $this->key($challenge);
            $sessionDigest = $this->sessionDigest($session);
            $lock = $this->locks->createLock($key, autoRelease: false);
            if (!$lock->acquire()) {
                throw new PasskeyException('The passkey challenge is in use.');
            }

            try {
                $item = $this->cache->getItem($key);
                $record = $item->isHit() ? $item->get() : null;
                if (
                    !$record instanceof PasskeyChallenge
                    || $record->expiresAt <= time()
                    || $record->purpose !== $purpose
                    || !hash_equals($record->sessionDigest, $sessionDigest)
                    || $record->userId !== $userId
                    || $record->signupEmail !== $signupEmail
                    || !$this->cache->deleteItem($key)
                    || $lock->isExpired()
                ) {
                    throw new PasskeyException('Invalid or expired passkey challenge.');
                }

                return $record;
            } finally {
                $lock->release();
            }
        } catch (Exception $exception) {
            throw new PasskeyException('Could not complete the passkey challenge.', previous: $exception);
        }
    }

    private function key(string $challenge): string
    {
        return hash('sha256', implode("\0", [
            'dv_auth.passkey',
            $this->configuration->rpId,
            ...$this->configuration->origins,
            $challenge,
        ]));
    }

    private function sessionDigest(SessionInterface $session): string
    {
        if (!$session->start() || $session->getId() === '') {
            throw new PasskeyException('A browser session is required.');
        }

        return hash('sha256', $session->getId());
    }
}
