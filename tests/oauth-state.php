<?php

namespace Druidvav\AuthBundle\Tests;

use Druidvav\AuthBundle\OAuth\OAuthStateStore;
use InvalidArgumentException;
use Psr\Cache\CacheItemInterface;
use RuntimeException;
use Symfony\Component\Cache\Adapter\ArrayAdapter;
use Symfony\Component\Lock\LockFactory;
use Symfony\Component\Lock\Store\InMemoryStore;

require __DIR__ . '/bootstrap.php';

$cache = new ArrayAdapter();
$locks = new LockFactory(new InMemoryStore());
$store = new OAuthStateStore($cache, $locks);
$otherStore = new OAuthStateStore($cache, $locks);
$browser = str_repeat('A', 43);
$otherBrowser = str_repeat('B', 64);
$requestToken = str_repeat('C', 43);

$login = $store->issue('provider-a', $browser);
check(preg_match('/\A[a-f0-9]{64}\z/', $login) === 1, 'State must be 64 lowercase hex characters.');
check($login !== $store->issue('provider-a', $browser), 'Each login must receive a new state.');
check($otherStore->consume($login, 'provider-b', $browser) === null, 'Accepted state for a different provider.');
check($otherStore->consume($login, 'provider-a', $otherBrowser) === null, 'Accepted state for a different browser.');
check($otherStore->consume($login, 'provider-a', '') === null, 'Accepted state without a browser secret.');
$loginState = $otherStore->consume($login, 'provider-a', $browser);
check($loginState !== null && $loginState->userId === null && $loginState->requestToken === null, 'Lost the original login state.');
check($store->consume($login, 'provider-a', $browser) === null, 'Accepted a replay across instances.');

$continuation = $store->issue('provider-a', $browser, requestToken: $requestToken);
$continuationState = $otherStore->consume($continuation, 'provider-a', $browser);
check($continuationState !== null && $continuationState->userId === null && $continuationState->requestToken === $requestToken, 'Lost the request token.');
check($store->consume($continuation, 'provider-a', $browser) === null, 'Accepted a continuation replay.');

$targetPath = '/en/forecast?view=table';
$targetedLogin = $store->issue('provider-a', $browser, targetPath: $targetPath);
check($otherStore->consume($targetedLogin, 'provider-a', $browser)?->targetPath === $targetPath, 'Lost the browser login target.');
check($store->consume($targetedLogin, 'provider-a', $browser) === null, 'Accepted a targeted login replay.');

$oldLink = $store->issue('provider-a', $browser, userId: 15);
$newLink = $store->issue('provider-b', $otherBrowser, userId: 15);
$otherUserLink = $store->issue('provider-a', $browser, userId: 16);
check($otherStore->consume($oldLink, 'provider-a', $browser) === null, 'Accepted a superseded account link.');
$linkState = $otherStore->consume($newLink, 'provider-b', $otherBrowser);
check($linkState !== null && $linkState->userId === 15 && $linkState->requestToken === null, 'Lost the original account link.');
check($store->consume($newLink, 'provider-b', $otherBrowser) === null, 'Accepted an account link replay.');
check($otherStore->consume($otherUserLink, 'provider-a', $browser)?->userId === 16, 'Lost a different user’s account link.');

foreach (['', 'oauth-link.' . $login, $login . "\n", substr($login, 1), strtoupper($login)] as $invalidState) {
    check($store->consume($invalidState, 'provider-a', $browser) === null, 'Accepted malformed state.');
}
foreach ([
    ['provider a', $browser, null, null],
    ['provider-a', 'short', null, null],
    ['provider-a', $browser, 0, null],
    ['provider-a', $browser, 15, $requestToken],
    ['provider-a', $browser, 15, null, $targetPath],
    ['provider-a', $browser, null, $requestToken, $targetPath],
    ['provider-a', $browser, null, ''],
    ['provider-a', $browser, null, "with\nnewline"],
] as $invalidArguments) {
    expectException(InvalidArgumentException::class, fn () => $store->issue(...$invalidArguments), 'Issued state with invalid parameters.');
}

$expiringState = $store->issue('provider-a', $browser);
$expiringKey = hash('sha256', 'dv_auth.oauth_state.' . $expiringState);
$expiringItem = $cache->getItem($expiringKey);
$record = $expiringItem->get();
check($record['expiresAt'] >= time() + OAuthStateStore::TTL - 1, 'Recorded expiry is shorter than the configured lifetime.');
check($record['expiresAt'] <= time() + OAuthStateStore::TTL, 'Recorded expiry is longer than the configured lifetime.');
$record['expiresAt'] = time();
$cache->save($expiringItem->set($record));
check($store->consume($expiringState, 'provider-a', $browser) === null, 'Accepted expired state still present in cache.');

$contendedState = $store->issue('provider-a', $browser);
$lock = $locks->createLock(hash('sha256', 'dv_auth.oauth_state.' . $contendedState));
check($lock->acquire(), 'Could not acquire the test contention lock.');
check($otherStore->consume($contendedState, 'provider-a', $browser) === null, 'Accepted state while another consumer held the lock.');
$lock->release();
check($otherStore->consume($contendedState, 'provider-a', $browser) !== null, 'Lost state after lock contention.');

$failureCache = new class extends ArrayAdapter {
    public bool $failSave = false;
    public bool $failDelete = false;

    public function save(CacheItemInterface $item): bool
    {
        return !$this->failSave && parent::save($item);
    }

    public function deleteItem(mixed $key): bool
    {
        return !$this->failDelete && parent::deleteItem($key);
    }
};
$failureStore = new OAuthStateStore($failureCache, $locks);
$failureState = $failureStore->issue('provider-a', $browser);
$failureCache->failDelete = true;
check($failureStore->consume($failureState, 'provider-a', $browser) === null, 'Accepted state after failed deletion.');
$failureCache->failDelete = false;
check($failureStore->consume($failureState, 'provider-a', $browser) !== null, 'Could not retry consumption after cache recovery.');
$failureCache->failSave = true;
expectException(RuntimeException::class, fn () => $failureStore->issue('provider-a', $browser), 'Issued state after failed save.');

echo "OAuth state checks passed.\n";
