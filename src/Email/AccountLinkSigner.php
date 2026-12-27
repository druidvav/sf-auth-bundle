<?php

namespace Druidvav\AuthBundle\Email;

use DateTimeImmutable;
use InvalidArgumentException;
use Symfony\Component\PropertyAccess\PropertyAccessorInterface;
use Symfony\Component\Security\Core\Signature\Exception\InvalidSignatureException;
use Symfony\Component\Security\Core\Signature\SignatureHasher;
use Symfony\Component\Security\Core\User\UserInterface;

final readonly class AccountLinkSigner
{
    public const int DEFAULT_ACTIVATION_LIFETIME = 7 * 24 * 60 * 60;
    public const int DEFAULT_RESTORE_LIFETIME = 24 * 60 * 60;

    private SignatureHasher $activationHasher;
    private SignatureHasher $restoreHasher;

    public function __construct(
        private PropertyAccessorInterface $propertyAccessor,
        #[\SensitiveParameter] string $secret,
        private int $activationLifetime = self::DEFAULT_ACTIVATION_LIFETIME,
        private int $restoreLifetime = self::DEFAULT_RESTORE_LIFETIME,
    ) {
        if ($secret === '') {
            throw new InvalidArgumentException('A non-empty secret is required to sign account links.');
        }

        if ($activationLifetime < 1 || $restoreLifetime < 1) {
            throw new InvalidArgumentException('Account link lifetimes must be positive.');
        }

        $this->activationHasher = new SignatureHasher(
            $propertyAccessor,
            ['id', 'email', 'emailConfirmed'],
            hash_hmac('sha256', 'druidvav/auth-bundle:account-link:activation', $secret, true),
        );
        $this->restoreHasher = new SignatureHasher(
            $propertyAccessor,
            ['id', 'password'],
            hash_hmac('sha256', 'druidvav/auth-bundle:account-link:restore', $secret, true),
        );
    }

    public function activation(UserInterface $user): SignedAccountLink
    {
        $this->requireUnconfirmedEmail($user);

        return $this->issue($this->activationHasher, $user, $this->activationLifetime);
    }

    public function restore(UserInterface $user): SignedAccountLink
    {
        return $this->issue($this->restoreHasher, $user, $this->restoreLifetime);
    }

    public function verifyActivation(UserInterface $user, string $token): void
    {
        $this->requireUnconfirmedEmail($user);
        $this->verify($this->activationHasher, $user, $token);
    }

    public function verifyRestore(UserInterface $user, string $token): void
    {
        $this->verify($this->restoreHasher, $user, $token);
    }

    private function issue(SignatureHasher $hasher, UserInterface $user, int $lifetime): SignedAccountLink
    {
        $this->requireUserId($user);

        $expires = time() + $lifetime;
        $hash = $hasher->computeSignatureHash($user, $expires);

        return new SignedAccountLink($expires . '-' . $hash, new DateTimeImmutable('@' . $expires));
    }

    private function verify(SignatureHasher $hasher, UserInterface $user, string $token): void
    {
        $this->requireUserId($user);

        if (!preg_match('/\A([1-9][0-9]{0,18})-([A-Za-z0-9_~-]+)\z/', $token, $parts)) {
            throw new InvalidSignatureException('Invalid account link.');
        }

        $expires = (int) $parts[1];
        if ((string) $expires !== $parts[1]) {
            throw new InvalidSignatureException('Invalid account link.');
        }

        $hasher->verifySignatureHash($user, $expires, $parts[2]);
    }

    private function requireUnconfirmedEmail(UserInterface $user): void
    {
        if ($this->propertyAccessor->getValue($user, 'emailConfirmed') !== false) {
            throw new InvalidSignatureException('Email address is already confirmed.');
        }
    }

    private function requireUserId(UserInterface $user): void
    {
        $id = $this->propertyAccessor->getValue($user, 'id');
        if ($id === null || $id === '') {
            throw new InvalidSignatureException('A user ID is required for an account link.');
        }
    }
}
