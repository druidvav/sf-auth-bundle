<?php

namespace Druidvav\AuthBundle\Tests;

use CBOR\ByteStringObject;
use CBOR\MapObject;
use CBOR\NegativeIntegerObject;
use CBOR\TextStringObject;
use CBOR\UnsignedIntegerObject;
use Druidvav\AuthBundle\Passkey\PasskeyChallenge;
use Druidvav\AuthBundle\Passkey\PasskeyChallengeStore;
use Druidvav\AuthBundle\Passkey\PasskeyConfiguration;
use Druidvav\AuthBundle\Passkey\PasskeyException;
use Druidvav\AuthBundle\Passkey\WebAuthn;
use InvalidArgumentException;
use ParagonIE\ConstantTime\Base64UrlSafe;
use Symfony\Component\Cache\Adapter\ArrayAdapter;
use Symfony\Component\HttpFoundation\Session\Session;
use Symfony\Component\HttpFoundation\Session\Storage\MockArraySessionStorage;
use Symfony\Component\Lock\LockFactory;
use Symfony\Component\Lock\Store\InMemoryStore;

require __DIR__ . '/bootstrap.php';

$origin = 'https://login.example.com';
$rpId = 'example.com';
$configuration = new PasskeyConfiguration($rpId, 'Test RP', [$origin]);
$webAuthn = new WebAuthn($configuration);
$cache = new ArrayAdapter();
$locks = new LockFactory(new InMemoryStore());
$challenges = new PasskeyChallengeStore($cache, $locks, $configuration);
$session = new Session(new MockArraySessionStorage());
$otherSession = new Session(new MockArraySessionStorage());
$handle = random_bytes(32);
$id = random_bytes(32);
$encodedHandle = Base64UrlSafe::encodeUnpadded($handle);
$encodedId = Base64UrlSafe::encodeUnpadded($id);

expectException(InvalidArgumentException::class, static fn () => new PasskeyConfiguration(
    $rpId, 'Test RP', ['http://login.example.com'],
), 'HTTP allowed outside localhost');
expectException(InvalidArgumentException::class, static fn () => new PasskeyConfiguration(
    $rpId, 'Test RP', ['https://example.com/'],
), 'Origin with a path was accepted');
expectException(InvalidArgumentException::class, static fn () => new PasskeyConfiguration(
    $rpId, 'Test RP', ['https://unrelated.example.net'],
), 'Unrelated origin was accepted');
new PasskeyConfiguration('localhost', 'Local development', ['http://localhost:8000']);

$creation = $webAuthn->creationOptions('person@example.com', 'Test Person', $handle, []);
$creationJson = $webAuthn->publicOptions($creation);
check($creationJson['user']['id'] === $encodedHandle, 'The public handle must use base64url');
check($creationJson['authenticatorSelection']['residentKey'] === 'required', 'Registration must require a discoverable key');
check($creationJson['authenticatorSelection']['userVerification'] === 'required', 'Registration must require user verification');

$challenges->issue($session, $creation, 'signup', signupEmail: 'person@example.com');
expectException(PasskeyException::class, static fn () => $challenges->consume(
    $otherSession, $creation->challenge, 'signup', signupEmail: 'person@example.com',
), 'Challenge from another browser accepted');
expectException(PasskeyException::class, static fn () => $challenges->consume(
    $session, $creation->challenge, 'link', 23,
), 'Challenge with a different purpose accepted');
expectException(PasskeyException::class, static fn () => $challenges->consume(
    $session, $creation->challenge, 'signup', signupEmail: 'other@example.com',
), 'Challenge with a different signup account accepted');
check($challenges->consume(
    $session, $creation->challenge, 'signup', signupEmail: 'person@example.com',
)->options->challenge === $creation->challenge, 'The matching challenge should be available');
expectException(PasskeyException::class, static fn () => $challenges->consume(
    $session, $creation->challenge, 'signup', signupEmail: 'person@example.com',
), 'Replayed challenge accepted');

$challenges->issue($session, $creation, 'link', 23);
expectException(PasskeyException::class, static fn () => $challenges->consume(
    $session, $creation->challenge, 'link', 24,
), 'Challenge with a different account ID accepted');
$otherScope = new PasskeyChallengeStore($cache, $locks, new PasskeyConfiguration($rpId, 'Other RP', ['https://example.com']));
expectException(PasskeyException::class, static fn () => $otherScope->consume(
    $session, $creation->challenge, 'link', 23,
), 'Challenge with a different configured origin scope accepted');
$key = hash('sha256', implode("\0", ['dv_auth.passkey', $rpId, $origin, $creation->challenge]));
$item = $cache->getItem($key);
$live = $item->get();
$expired = new PasskeyChallenge(
    $live->options, $live->purpose, $live->sessionDigest, $live->userId, $live->signupEmail, time() - 1,
);
$cache->save($item->set($expired));
expectException(PasskeyException::class, static fn () => $challenges->consume(
    $session, $creation->challenge, 'link', 23,
), 'Expired challenge accepted');
$challenges->issue($session, $creation, 'link', 23);
$session->migrate();
expectException(PasskeyException::class, static fn () => $challenges->consume(
    $session, $creation->challenge, 'link', 23,
), 'Challenge from the previous session ID accepted');

$key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
check($key !== false, 'Could not make a synthetic passkey');
$details = openssl_pkey_get_details($key);
check(is_array($details) && isset($details['ec']['x'], $details['ec']['y']), 'Could not read the public key');
$cose = MapObject::create()
    ->add(UnsignedIntegerObject::create(1), UnsignedIntegerObject::create(2))
    ->add(UnsignedIntegerObject::create(3), NegativeIntegerObject::create(-7))
    ->add(NegativeIntegerObject::create(-1), UnsignedIntegerObject::create(1))
    ->add(NegativeIntegerObject::create(-2), ByteStringObject::create(str_pad($details['ec']['x'], 32, "\0", STR_PAD_LEFT)))
    ->add(NegativeIntegerObject::create(-3), ByteStringObject::create(str_pad($details['ec']['y'], 32, "\0", STR_PAD_LEFT)));

$encode = Base64UrlSafe::encodeUnpadded(...);
$rpIdHash = hash('sha256', $rpId, true);
$attestedCredential = str_repeat("\0", 16) . pack('n', strlen($id)) . $id . $cose;
$publicKeyCredential = static fn (array $response): array => [
    'id' => $encodedId,
    'rawId' => $encodedId,
    'type' => 'public-key',
    'response' => $response,
    'clientExtensionResults' => [],
];
$clientData = static fn (
    string $type,
    string $challenge,
    string $origin,
    bool $crossOrigin = false,
): string => json_encode(compact('type', 'challenge', 'origin', 'crossOrigin'), JSON_THROW_ON_ERROR);
$attestation = static function (
    int $flags,
    string $attestationOrigin,
    bool $crossOrigin = false,
) use ($publicKeyCredential, $clientData, $creationJson, $encode, $rpIdHash, $attestedCredential): array {
    $authenticatorData = $rpIdHash . chr($flags) . pack('N', 0) . $attestedCredential;
    $attestationObject = MapObject::create()
        ->add(TextStringObject::create('fmt'), TextStringObject::create('none'))
        ->add(TextStringObject::create('attStmt'), MapObject::create())
        ->add(TextStringObject::create('authData'), ByteStringObject::create($authenticatorData));

    return $publicKeyCredential([
        'clientDataJSON' => $encode($clientData('webauthn.create', $creationJson['challenge'], $attestationOrigin, $crossOrigin)),
        'attestationObject' => $encode((string) $attestationObject),
        'transports' => ['internal'],
    ]);
};

$registration = $webAuthn->readCredential($attestation(0x45, $origin));
$record = $webAuthn->register($registration, $creation);
check($record['userHandle'] === $encodedHandle && $record['publicKeyCredentialId'] === $encodedId, 'Wrong credential identity was stored');
expectException(PasskeyException::class, static fn () => $webAuthn->register(
    $webAuthn->readCredential($attestation(0x41, $origin)), $creation,
), 'Registration without user verification accepted');
foreach ([$origin . '/path', 'https://other.example.com', $origin . ':8443'] as $wrongOrigin) {
    expectException(PasskeyException::class, static fn () => $webAuthn->readCredential(
        $attestation(0x45, $wrongOrigin),
    ), 'Unconfigured registration origin accepted');
}
expectException(PasskeyException::class, static fn () => $webAuthn->readCredential(
    $attestation(0x45, $origin, true),
), 'Cross-origin registration accepted');
$wrongId = $attestation(0x45, $origin);
$wrongId['id'] = $wrongId['rawId'] = $encode(random_bytes(32));
expectException(PasskeyException::class, static fn () => $webAuthn->register(
    $webAuthn->readCredential($wrongId), $creation,
), 'A credential ID different from the attested credential ID was accepted');
$malformed = $attestation(0x45, $origin);
$malformed['response']['transports'] = 'wrong';
expectException(PasskeyException::class, static fn () => $webAuthn->readCredential($malformed), 'Malformed credential was accepted');

$request = $webAuthn->requestOptions();
$requestJson = $webAuthn->publicOptions($request);
check($requestJson['allowCredentials'] === [] && $requestJson['userVerification'] === 'required', 'Login must require discoverable UV');
$assertion = static function (
    array $options,
    int $flags = 0x05,
    ?string $assertionHandle = null,
) use ($publicKeyCredential, $clientData, $encode, $rpIdHash, $key, $origin): array {
    $json = $clientData('webauthn.get', $options['challenge'], $origin);
    $authenticatorData = $rpIdHash . chr($flags) . pack('N', 1);
    check(openssl_sign($authenticatorData . hash('sha256', $json, true), $signature, $key, OPENSSL_ALGO_SHA256), 'Could not sign fixture');

    return $publicKeyCredential([
        'clientDataJSON' => $encode($json),
        'authenticatorData' => $encode($authenticatorData),
        'signature' => $encode($signature),
        'userHandle' => $assertionHandle,
    ]);
};

$proof = $webAuthn->readCredential($assertion($requestJson, assertionHandle: $encodedHandle));
$updated = $webAuthn->authenticate($proof, $request, $record, $encodedHandle);
check($updated['counter'] === 1, 'Assertion counter was not persisted in the returned record');
expectException(PasskeyException::class, static fn () => $webAuthn->authenticate(
    $proof, $request, $updated, $encodedHandle,
), 'An assertion with a repeated authenticator counter was accepted');
expectException(PasskeyException::class, static fn () => $webAuthn->authenticate(
    $proof, $webAuthn->requestOptions(), $record, $encodedHandle,
), 'An assertion for a different challenge was accepted');
expectException(PasskeyException::class, static fn () => $webAuthn->authenticate(
    $webAuthn->readCredential($assertion($requestJson)), $request, $record, $encodedHandle,
), 'A discoverable assertion without a user handle was accepted');
expectException(PasskeyException::class, static fn () => $webAuthn->authenticate(
    $webAuthn->readCredential($assertion($requestJson, assertionHandle: $encode(random_bytes(32)))),
    $request,
    $record,
    $encodedHandle,
), 'An assertion for a different user handle was accepted');
expectException(PasskeyException::class, static fn () => $webAuthn->authenticate(
    $webAuthn->readCredential($assertion($requestJson, 0x01, $encodedHandle)), $request, $record, $encodedHandle,
), 'Assertion without user verification accepted');

echo "Passkey core tests passed.\n";
