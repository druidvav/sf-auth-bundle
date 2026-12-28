<?php

namespace Druidvav\AuthBundle\Tests;

use Druidvav\AuthBundle\OAuth\OAuthBrowserState;
use Druidvav\AuthBundle\OAuth\OAuthStateStore;
use InvalidArgumentException;
use RuntimeException;
use Symfony\Component\Cache\Adapter\ArrayAdapter;
use Symfony\Component\HttpFoundation\Cookie;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Lock\LockFactory;
use Symfony\Component\Lock\Store\InMemoryStore;

require __DIR__ . '/bootstrap.php';

$cache = new ArrayAdapter();
$locks = new LockFactory(new InMemoryStore());
$browser = new OAuthBrowserState(new OAuthStateStore($cache, $locks));
$callback = new OAuthBrowserState(new OAuthStateStore($cache, $locks));
$beforeIssue = time();
$login = $browser->issue('provider-a');
$apple = $browser->issue('apple', requestToken: 'native-request');

$cookie = $login->cookie;
check(str_starts_with($cookie->getName(), '__Host-'), 'The browser cookie must use the __Host- prefix.');
check($cookie->getName() !== $apple->cookie->getName(), 'Concurrent states share a cookie name.');
check($cookie->getValue() !== $apple->cookie->getValue(), 'Concurrent states share a cookie secret.');
check($cookie->getValue() !== $login->state, 'The URL state exposes the cookie secret.');
check($cookie->getPath() === '/' && $cookie->getDomain() === null, 'The browser cookie scope is invalid.');
check($cookie->isSecure() && $cookie->isHttpOnly() && $cookie->getSameSite() === Cookie::SAMESITE_NONE, 'The browser cookie attributes are invalid.');
check($cookie->getExpiresTime() >= $beforeIssue + 600 && $cookie->getExpiresTime() <= time() + 600, 'The browser cookie must expire in ten minutes.');

$cookies = [
    $cookie->getName() => $cookie->getValue(),
    $apple->cookie->getName() => $apple->cookie->getValue(),
];
$get = new Request(['state' => $login->state], ['state' => $apple->state], cookies: $cookies);
$post = new Request(['state' => $login->state], ['state' => $apple->state], cookies: $cookies, server: ['REQUEST_METHOD' => 'POST']);

foreach ([
    new Request(['state' => $login->state]),
    new Request(['state' => $login->state], cookies: [$apple->cookie->getName() => $apple->cookie->getValue()]),
    new Request(['state' => $login->state], cookies: [$cookie->getName() => $apple->cookie->getValue()]),
    new Request(['state' => $login->state], cookies: [$cookie->getName() => [$cookie->getValue()]]),
    new Request(['state' => [$login->state]], cookies: $cookies),
    new Request(['state' => $login->state . "\n"], cookies: $cookies),
    new Request(['state' => $login->state], cookies: $cookies, server: ['REQUEST_METHOD' => 'POST']),
    new Request(request: ['state' => $login->state], cookies: $cookies),
    new Request(attributes: ['state' => $login->state], cookies: $cookies),
    new Request(['state' => $login->state], cookies: $cookies, server: ['REQUEST_METHOD' => 'HEAD']),
] as $invalid) {
    check($callback->consume($invalid, 'provider-a') === null, 'Accepted an invalid callback.');
}

check($callback->consume($get, 'apple') === null, 'Accepted a callback for the wrong provider.');
check($callback->resumeLink($get, 'provider-a') === null, 'Resumed an ordinary login as an account link.');
$loginState = $callback->consume($get, 'provider-a');
check($loginState !== null && $loginState->userId === null && $loginState->requestToken === null, 'GET callback lost the login state.');
check($callback->consume($get, 'provider-a') === null, 'Accepted a replayed GET callback.');

$response = new Response();
$response->headers->setCookie(new Cookie('session', 'unchanged'));
$callback->clear(new Request(['state' => [$login->state]], cookies: $cookies), $response);
check(count($response->headers->getCookies()) === 1, 'Malformed state changed response cookies.');
$callback->clear($get, $response);
$cleared = [];
foreach ($response->headers->getCookies() as $responseCookie) {
    $cleared[$responseCookie->getName()] = $responseCookie;
}
check(count($cleared) === 2 && isset($cleared[$cookie->getName()]), 'Cookie cleanup must target only the callback state.');
check($cleared['session']->getValue() === 'unchanged', 'Cookie cleanup changed the session cookie.');
$expired = $cleared[$cookie->getName()];
check($expired->getExpiresTime() < time() && $expired->getMaxAge() === 0, 'Cleanup must expire the state cookie.');
check($expired->getPath() === '/' && $expired->getDomain() === null, 'Cleanup must match the original cookie scope.');
check($expired->isSecure() && $expired->isHttpOnly() && $expired->getSameSite() === Cookie::SAMESITE_NONE, 'Cleanup must preserve the browser cookie attributes.');

$appleState = $callback->consume($post, 'apple');
check($appleState?->requestToken === 'native-request', 'POST callback lost the continuation state.');
check($callback->consume($post, 'apple') === null, 'Accepted a replayed POST callback.');

$link = $browser->issue('provider-a', userId: 42);
$linkRequest = new Request(['state' => $link->state], cookies: [$link->cookie->getName() => $link->cookie->getValue()]);
check($callback->resumeLink($linkRequest, 'provider-a') === null, 'Resumed an ordinary GET link as a continuation.');
$linkState = $callback->consume($linkRequest, 'provider-a');
check($linkState?->userId === 42, 'Browser challenge lost the link owner.');
expectException(InvalidArgumentException::class, fn () => $callback->deferLink('provider-a', $linkState, 'code', null), 'Deferred an account link from a GET callback.');

function linkPost(OAuthBrowserState $browser, int $userId): array
{
    $link = $browser->issue('apple', userId: $userId);
    $request = new Request(
        request: ['state' => $link->state],
        cookies: [$link->cookie->getName() => $link->cookie->getValue()],
        server: ['REQUEST_METHOD' => 'POST'],
    );

    return [$link, $request];
}

[$appleLink, $appleLinkPost] = linkPost($browser, 42);
$sourceState = $callback->consume($appleLinkPost, 'apple');
check($sourceState?->userId === 42, 'POST callback lost the link owner.');
expectException(InvalidArgumentException::class, fn () => $callback->deferLink('other-provider', $sourceState, 'code', null), 'Deferred a link for a different provider.');
$userPayload = '{"name":{"firstName":"Example"}}';
$resume = $callback->deferLink('apple', $sourceState, 'example-code', $userPayload);
check($resume->cookie->getExpiresTime() <= time() + 60, 'Continuation exceeded its short lifetime.');
check($resume->cookie->getName() !== $appleLink->cookie->getName(), 'Continuation reused the source cookie.');
expectException(RuntimeException::class, fn () => $callback->deferLink('apple', $sourceState, 'code', null), 'Deferred the source state twice.');
$resumeCookies = [$resume->cookie->getName() => $resume->cookie->getValue()];
$resumeGet = new Request(['state' => $resume->state], cookies: $resumeCookies);
$resumePost = new Request(request: ['state' => $resume->state], cookies: $resumeCookies, server: ['REQUEST_METHOD' => 'POST']);
check($callback->consume($resumeGet, 'apple') === null, 'Ordinary consumption accepted a link continuation.');
check($callback->resumeLink($resumePost, 'apple') === null, 'Resumed a link on POST.');
check($callback->resumeLink(new Request(['state' => $resume->state]), 'apple') === null, 'Resumed a link without its cookie.');
$resumed = $callback->resumeLink($resumeGet, 'apple');
check($resumed?->userId === 42 && $resumed->code === 'example-code' && $resumed->user === $userPayload, 'Resumed link lost its server-side payload.');
check($callback->resumeLink($resumeGet, 'apple') === null, 'Resumed a link twice.');

[, $supersededPost] = linkPost($browser, 42);
$supersededSource = $callback->consume($supersededPost, 'apple');
check($supersededSource !== null, 'Could not consume the link before supersession.');
[, $latestPost] = linkPost($browser, 42);
expectException(RuntimeException::class, fn () => $callback->deferLink('apple', $supersededSource, 'code', null), 'Deferred a superseded source state.');
$latestSource = $callback->consume($latestPost, 'apple');
check($latestSource !== null, 'Could not consume the latest link after failed deferral.');
$supersededResume = $callback->deferLink('apple', $latestSource, 'code', null);
[, $newPost] = linkPost($browser, 42);
$supersededResumeGet = new Request(['state' => $supersededResume->state], cookies: [$supersededResume->cookie->getName() => $supersededResume->cookie->getValue()]);
check($callback->resumeLink($supersededResumeGet, 'apple') === null, 'Resumed a superseded link continuation.');
check($callback->consume($newPost, 'apple')?->userId === 42, 'Lost the newer link after a stale continuation.');

[$shortLink, $shortPost] = linkPost($browser, 42);
$shortKey = hash('sha256', 'dv_auth.oauth_state.' . $shortLink->state);
$item = $cache->getItem($shortKey);
$record = $item->get();
$record['expiresAt'] = time() + 30;
$cache->save($item->set($record));
$shortSource = $callback->consume($shortPost, 'apple');
check($shortSource !== null, 'Could not consume the short-lived source before expiry.');
$shortResume = $callback->deferLink('apple', $shortSource, 'code', null);
check($shortResume->cookie->getExpiresTime() === $record['expiresAt'], 'Continuation extended the original deadline.');

echo "OAuth browser state checks passed.\n";
