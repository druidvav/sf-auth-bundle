<?php

namespace Druidvav\AuthBundle\Passkey;

use Doctrine\DBAL\Exception\UniqueConstraintViolationException;
use Druidvav\AuthBundle\Contract\AuthUserInterface;
use Druidvav\AuthBundle\Contract\OAuthUserInterface;
use Druidvav\AuthBundle\Contract\RegistrationUserInterface;
use Druidvav\AuthBundle\Email\AuthMailer;
use Druidvav\AuthBundle\Entity\AbstractUserPasskey;
use Druidvav\AuthBundle\Event\PasskeyAddedEvent;
use Druidvav\AuthBundle\Event\PasskeyRemovedEvent;
use Druidvav\AuthBundle\Repository\UserOAuthRepository;
use Druidvav\AuthBundle\Repository\UserPasskeyRepository;
use Exception;
use ParagonIE\ConstantTime\Base64UrlSafe;
use Psr\Log\LoggerInterface;
use Symfony\Component\HttpFoundation\Session\SessionInterface;
use Symfony\Contracts\EventDispatcher\EventDispatcherInterface;
use Symfony\Contracts\Translation\TranslatorInterface;
use Webauthn\AuthenticatorAssertionResponse;
use Webauthn\PublicKeyCredentialCreationOptions;
use Webauthn\PublicKeyCredentialRequestOptions;

final readonly class PasskeyService
{
    private const string SIGNUP = 'signup';
    private const string LINK = 'link';
    private const string LOGIN = 'login';

    private WebAuthn $webAuthn;

    public function __construct(
        PasskeyConfiguration $configuration,
        private PasskeyChallengeStore $challenges,
        private UserPasskeyRepository $repository,
        private EventDispatcherInterface $dispatcher,
        private AuthMailer $mailer,
        private TranslatorInterface $translator,
        private LoggerInterface $logger,
        private ?UserOAuthRepository $oauth = null,
    ) {
        $this->webAuthn = new WebAuthn($configuration);
    }

    public function registrationOptions(
        SessionInterface $session,
        ?AuthUserInterface $user = null,
        ?RegistrationUserInterface $signup = null,
    ): array {
        [$userId, $email, $purpose] = $this->registrationBinding($user, $signup);
        $account = $user ?? $signup;
        $fullName = $account instanceof RegistrationUserInterface ? trim($account->getFullName()) : '';
        $passkeys = $user === null ? [] : $this->repository->findByUser($user);
        $handle = $passkeys === [] ? random_bytes(32) : Base64UrlSafe::decodeNoPadding($passkeys[0]->getUserHandle());
        $options = $this->webAuthn->creationOptions(
            $email,
            $fullName === '' ? $email : $fullName,
            $handle,
            array_map(static fn (AbstractUserPasskey $passkey): string => $passkey->getCredentialId(), $passkeys),
        );
        $this->challenges->issue($session, $options, $purpose, $userId, $user === null ? $email : null);

        return $this->webAuthn->publicOptions($options);
    }

    public function verifyRegistration(
        SessionInterface $session,
        #[\SensitiveParameter] array $credential,
        ?AuthUserInterface $user = null,
        ?RegistrationUserInterface $signup = null,
    ): VerifiedPasskey {
        [$userId, $email, $purpose] = $this->registrationBinding($user, $signup);
        $credential = $this->webAuthn->readCredential($credential);
        $signupEmail = $user === null ? $email : null;
        $challenge = $this->challenges->consume(
            $session,
            $credential->response->clientDataJSON->challenge,
            $purpose,
            $userId,
            $signupEmail,
        );
        if (!$challenge->options instanceof PublicKeyCredentialCreationOptions) {
            throw new PasskeyException('Invalid passkey registration challenge.');
        }

        $source = $this->webAuthn->register($credential, $challenge->options);

        return new VerifiedPasskey($source['publicKeyCredentialId'], $source['userHandle'], $source, $userId, $signupEmail);
    }

    /** Persists the initial key in the caller's signup transaction. */
    public function saveRegistration(AuthUserInterface $user, VerifiedPasskey $passkey, string $name): AbstractUserPasskey
    {
        if (
            !$this->repository->isNewAccount($user)
            || $passkey->userId !== null
            || $passkey->signupEmail !== $this->normalizeEmail($user->getEmail())
        ) {
            throw new PasskeyException('The passkey belongs to a different registration.');
        }

        return $this->persist($user, $passkey, $this->normalizeName($name));
    }

    public function add(
        SessionInterface $session,
        AuthUserInterface $user,
        #[\SensitiveParameter] array $credential,
        string $name,
    ): AbstractUserPasskey {
        $name = $this->normalizeName($name);
        $verified = $this->verifyRegistration($session, $credential, $user);
        try {
            $passkey = $this->repository->withAccount($user, function (AuthUserInterface $account) use ($verified, $name): AbstractUserPasskey {
                if ($verified->userId !== $account->getId()) {
                    throw new PasskeyException('The passkey belongs to a different account.');
                }

                $handle = $this->repository->userHandle($account);
                if ($handle !== null && !hash_equals($handle, $verified->userHandle)) {
                    throw new PasskeyException('The passkey handle has changed. Start registration again.');
                }

                return $this->persist($account, $verified, $name);
            });
        } catch (UniqueConstraintViolationException $exception) {
            throw new PasskeyException('The passkey already exists.', previous: $exception);
        }

        if ($passkey === null) {
            throw new PasskeyException('The account is unavailable.');
        }

        $this->notify($user, true);

        return $passkey;
    }

    public function loginOptions(SessionInterface $session): array
    {
        $options = $this->webAuthn->requestOptions();
        $this->challenges->issue($session, $options, self::LOGIN);

        return $this->webAuthn->publicOptions($options);
    }

    public function login(SessionInterface $session, #[\SensitiveParameter] array $credential): AuthUserInterface
    {
        $credential = $this->webAuthn->readCredential($credential);
        if (!$credential->response instanceof AuthenticatorAssertionResponse) {
            throw new PasskeyException('Invalid passkey assertion.');
        }

        $challenge = $this->challenges->consume($session, $credential->response->clientDataJSON->challenge, self::LOGIN);
        if (!$challenge->options instanceof PublicKeyCredentialRequestOptions) {
            throw new PasskeyException('Invalid passkey login challenge.');
        }

        $credentialId = Base64UrlSafe::encodeUnpadded($credential->rawId);
        $user = $this->repository->withCredential(
            $credentialId,
            fn (array $source, string $handle): array => $this->webAuthn->authenticate(
                $credential,
                $challenge->options,
                $source,
                $handle,
            ),
        );

        return $user ?? throw new PasskeyException('The passkey could not sign in.');
    }

    /** @return list<AbstractUserPasskey> */
    public function list(AuthUserInterface $user): array
    {
        return $user->isLoginAllowed() ? $this->repository->findByUser($user) : [];
    }

    public function rename(AuthUserInterface $user, int $id, string $name): bool
    {
        $name = $this->normalizeName($name);

        return $this->repository->withAccount($user, function (AuthUserInterface $account) use ($id, $name): bool {
            $passkey = $this->repository->findForUser($account, $id);
            if ($passkey === null) {
                return false;
            }

            $passkey->setName($name);

            return true;
        }) ?? false;
    }

    public function canRemoveLast(AuthUserInterface $user): bool
    {
        $password = $user->getPassword();

        return ($password !== null && $password !== '')
            || ($user instanceof OAuthUserInterface && $this->oauth !== null && $this->oauth->findLinks($user) !== []);
    }

    public function remove(AuthUserInterface $user, int $id): bool
    {
        $removed = $this->repository->withAccount($user, function (AuthUserInterface $account) use ($id): bool {
            $passkey = $this->repository->findForUser($account, $id);
            if (
                $passkey === null
                || (!$this->canRemoveLast($account) && !$this->repository->hasOtherPasskey($account, $id))
            ) {
                return false;
            }

            $this->repository->remove($passkey);
            $this->dispatcher->dispatch(new PasskeyRemovedEvent($account, $passkey->getName()));

            return true;
        });

        if ($removed !== true) {
            return false;
        }

        $this->notify($user, false);

        return true;
    }

    private function persist(AuthUserInterface $user, VerifiedPasskey $passkey, string $name): AbstractUserPasskey
    {
        if ($this->repository->credentialExists($passkey->credentialId)) {
            throw new PasskeyException('The passkey already exists.');
        }

        $entity = $this->repository->create($user, $passkey->credentialId, $passkey->userHandle, $passkey->credentialSource, $name);
        $this->dispatcher->dispatch(new PasskeyAddedEvent($user, $name));

        return $entity;
    }

    /** @return array{?int, string, string} */
    private function registrationBinding(?AuthUserInterface $user, ?RegistrationUserInterface $signup): array
    {
        if ($user === null) {
            if ($signup === null || $signup->getId() !== null) {
                throw new PasskeyException('A new account is required to register this passkey.');
            }

            return [null, $this->normalizeEmail($signup->getEmail()), self::SIGNUP];
        }

        $id = $user->getId();
        if ($signup !== null || $id === null || !$user->isLoginAllowed()) {
            throw new PasskeyException('The account is unavailable.');
        }

        return [$id, $user->getEmail(), self::LINK];
    }

    private function normalizeEmail(string $email): string
    {
        return mb_strtolower(trim($email), 'UTF-8');
    }

    private function normalizeName(string $name): string
    {
        $name = trim($name);
        if (
            $name === ''
            || !mb_check_encoding($name, 'UTF-8')
            || mb_strlen($name, 'UTF-8') > 100
            || preg_match('/\p{Cc}/u', $name) === 1
        ) {
            throw new PasskeyException('Invalid passkey name.');
        }

        return $name;
    }

    private function notify(AuthUserInterface $user, bool $added): void
    {
        try {
            $this->mailer->passkeyChanged($user, $added, $this->translator->getLocale())->send();
        } catch (Exception $exception) {
            $this->logger->error('Failed to send the passkey change email.', ['exception' => $exception]);
        }
    }
}
