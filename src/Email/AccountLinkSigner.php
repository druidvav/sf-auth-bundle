<?php

namespace Druidvav\AuthBundle\Email;

use DateTimeImmutable;
use Druidvav\AuthBundle\Contract\AuthUserInterface;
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
    private SignatureHasher $emailChangeHasher;

    public function __construct(
        PropertyAccessorInterface $propertyAccessor,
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
        $this->emailChangeHasher = new SignatureHasher(
            $propertyAccessor,
            ['user.id', 'user.email', 'user.password', 'newEmail'],
            hash_hmac('sha256', 'druidvav/auth-bundle:account-link:email-change', $secret, true),
        );
    }

    public function activation(AuthUserInterface $user): SignedAccountLink
    {
        $this->requireUnconfirmedEmail($user);
        $this->requireUserId($user);

        return $this->issue($this->activationHasher, $user, $this->activationLifetime);
    }

    public function restore(AuthUserInterface $user): SignedAccountLink
    {
        $this->requireUserId($user);

        return $this->issue($this->restoreHasher, $user, $this->restoreLifetime);
    }

    public function emailChange(AuthUserInterface $user, string $newEmail): SignedAccountLink
    {
        $this->requireUserId($user);

        return $this->issue($this->emailChangeHasher, new PendingEmailChange($user, $newEmail), $this->activationLifetime);
    }

    public function verifyActivation(AuthUserInterface $user, string $token): void
    {
        $this->requireUnconfirmedEmail($user);
        $this->requireUserId($user);
        $this->verify($this->activationHasher, $user, $token);
    }

    public function verifyRestore(AuthUserInterface $user, string $token): void
    {
        $this->requireUserId($user);
        $this->verify($this->restoreHasher, $user, $token);
    }

    public function verifyEmailChange(AuthUserInterface $user, string $newEmail, string $token): void
    {
        $this->requireUserId($user);
        $this->verify($this->emailChangeHasher, new PendingEmailChange($user, $newEmail), $token);
    }

    private function issue(SignatureHasher $hasher, UserInterface $user, int $lifetime): SignedAccountLink
    {
        $expires = time() + $lifetime;
        $hash = $hasher->computeSignatureHash($user, $expires);

        return new SignedAccountLink($expires . '-' . $hash, new DateTimeImmutable('@' . $expires));
    }

    private function verify(SignatureHasher $hasher, UserInterface $user, string $token): void
    {
        if (!preg_match('/\A([1-9][0-9]{0,18})-([A-Za-z0-9_~-]+)\z/', $token, $parts)) {
            throw new InvalidSignatureException('Invalid account link.');
        }

        $expires = (int) $parts[1];
        if ((string) $expires !== $parts[1]) {
            throw new InvalidSignatureException('Invalid account link.');
        }

        $hasher->verifySignatureHash($user, $expires, $parts[2]);
    }

    private function requireUnconfirmedEmail(AuthUserInterface $user): void
    {
        if ($user->isEmailConfirmed()) {
            throw new InvalidSignatureException('Email address is already confirmed.');
        }
    }

    private function requireUserId(AuthUserInterface $user): void
    {
        if ($user->getId() === null) {
            throw new InvalidSignatureException('A user ID is required for an account link.');
        }
    }
}
