<?php

namespace Druidvav\AuthBundle\Tests;

use Druidvav\AuthBundle\Security\LoginSuccessHandler;
use Druidvav\AuthBundle\Security\LoginTarget;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Session\Session;
use Symfony\Component\HttpFoundation\Session\Storage\MockArraySessionStorage;
use Symfony\Component\Routing\Generator\UrlGenerator;
use Symfony\Component\Routing\RequestContext;
use Symfony\Component\Routing\Route;
use Symfony\Component\Routing\RouteCollection;
use Symfony\Component\Security\Core\Authentication\Token\UsernamePasswordToken;

require __DIR__ . '/bootstrap.php';

$targets = new LoginTarget('public');
$session = new Session(new MockArraySessionStorage());
$sessionKey = '_security.public.target_path';
$login = Request::create('https://example.test/en/user/login');
$login->setSession($session);

$validTarget = '/en/details/a%20b?view=short#info';
$login->query->set('_target_path', $validTarget);
$targets->remember($login);
check($session->get($sessionKey) === $validTarget, 'A valid explicit destination was not saved.');
check($targets->peek($login) === $validTarget, 'Peeking changed a valid destination.');

foreach ([
    [],
    '',
    'relative/path',
    '?key=value',
    '#fragment',
    '//example.test',
    'https://example.test/en/account',
    '/%2fexample.test',
    '/%252fexample.test',
    '/%5cexample.test',
    '/safe?x=%250d%250a',
    "/safe\n",
    '/' . str_repeat('a', 2048),
    '/en/user/login',
    '/user/logout/',
    '/ru/user/%2563heck',
    '/hy/user/switch-account',
    '/pt-BR/user/login/extra',
    '/en/user//logout',
    '/en/user/logout%3Fextra',
    '/en/details/../user/login',
    '/en/details/%2E%2E/user/login',
    '/en/account?_switch_user=admin',
    '/en/account?%5Fswitch%5Fuser[]=admin',
] as $unsafeTarget) {
    $login->query->set('_target_path', $unsafeTarget);
    $targets->remember($login);
    check($targets->peek($login) === $validTarget, 'An invalid explicit destination replaced the stored one.');
}
check($targets->consume($login) === $validTarget && $targets->consume($login) === null, 'A stored destination could not be consumed once.');

foreach ([
    ['https://example.test/en/details/a%20b?view=short#info', $validTarget],
    ['https://example.test:443', '/'],
    ['https://example.test/en/user/login', null],
    ['https://example.test/%2fexample.test', null],
    ['https://example.test:8443/en/details', null],
    ['http://example.test/en/details', null],
    ['https://example.test.evil.test/en/details', null],
    ['https://other.test/en/details', null],
    ['https://name@example.test/en/details', null],
    [['/en/details'], null],
] as [$stored, $expected]) {
    $session->set($sessionKey, $stored);
    check($targets->consume($login) === $expected && !$session->has($sessionKey), 'A stored destination was used or retained incorrectly.');
}

$mobile = '/en/app/complete/' . str_repeat('a', 43);
$session->set($sessionKey, $mobile);
check($targets->consume($login) === $mobile, 'A local continuation path was not preserved.');

$routes = new RouteCollection();
$routes->add('homepage', new Route('/home'));
$handler = new LoginSuccessHandler($targets, new UrlGenerator($routes, new RequestContext()), 'homepage');
$token = new UsernamePasswordToken(new TestUser(), 'public', ['ROLE_USER']);
$check = Request::create('https://example.test/en/user/check', 'POST');
$check->setSession($session);

$session->set($sessionKey, '/session-destination');
$check->request->set('_target_path', '/explicit-destination');
check($handler->onAuthenticationSuccess($check, $token)->getTargetUrl() === '/explicit-destination', 'A valid password-login form destination was ignored.');
check(!$session->has($sessionKey), 'A successful override left a stale session destination.');

$session->set($sessionKey, 'https://example.test/session-destination');
$check->request->set('_target_path', ['invalid']);
$check->query->set('_target_path', 'https://evil.test');
check($handler->onAuthenticationSuccess($check, $token)->getTargetUrl() === '/session-destination', 'An invalid explicit destination took precedence over the session.');
check($handler->onAuthenticationSuccess($check, $token)->getTargetUrl() === '/home', 'An invalid destination prevented the configured fallback.');

$check->query->set('_target_path', '/query-destination');
check($handler->onAuthenticationSuccess($check, $token)->getTargetUrl() === '/query-destination', 'A valid password-login query destination was ignored.');

echo "Login target checks passed.\n";
