<?php

namespace Druidvav\AuthBundle\Tests;

use Druidvav\AuthBundle\Routing\AuthRouteLoader;
use Druidvav\AuthBundle\Security\PasskeyAuthenticator;
use Druidvav\AuthBundle\Security\ProgrammaticLogin;
use Druidvav\AuthBundle\Security\RecentFullAuthentication;
use Druidvav\AuthBundle\Security\UserChecker;
use Symfony\Bundle\FrameworkBundle\Routing\AttributeRouteControllerLoader;
use Symfony\Component\Config\FileLocator;
use Symfony\Component\Config\Loader\LoaderResolver;
use Symfony\Component\DependencyInjection\Container;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\HttpFoundation\Session\Session;
use Symfony\Component\HttpFoundation\Session\Storage\MockArraySessionStorage;
use Symfony\Component\Routing\Loader\ContainerLoader;
use Symfony\Component\Routing\Loader\PhpFileLoader;
use Symfony\Component\Security\Core\Authentication\Token\RememberMeToken;
use Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorage;
use Symfony\Component\Security\Core\Authentication\Token\SwitchUserToken;
use Symfony\Component\Security\Core\Authentication\Token\UsernamePasswordToken;
use Symfony\Component\Security\Core\Exception\UserNotFoundException;
use Symfony\Component\Security\Core\User\UserInterface;
use Symfony\Component\Security\Csrf\TokenStorage\SessionTokenStorage;
use Symfony\Component\Security\Http\RememberMe\RememberMeDetails;
use Symfony\Component\Security\Http\RememberMe\RememberMeHandlerInterface;
use Symfony\Component\Security\Http\Session\SessionAuthenticationStrategy;

require __DIR__ . '/bootstrap.php';

$routeFlags = [
    PasskeyAuthenticator::ROUTE => [false, true, true, true],
    'dv_auth_passkey_login_options' => [false, true, true, true],
    'dv_auth_passkey_link_options' => [false, true, false, true],
    'dv_auth_passkey_link_complete' => [false, true, false, true],
    'dv_auth_passkey_rename' => [false, true, true, true],
    'dv_auth_passkey_remove' => [false, true, true, true],
    'dv_auth_passkey_registration' => [false, false, true, true],
    'dv_auth_passkey_registration_options' => [false, false, true, true],
    'dv_auth_passkey_registration_complete' => [false, false, true, true],
];
foreach ([[false, false], [true, false], [false, true], [true, true]] as $index => [$linking, $registration]) {
    $container = new Container();
    $container->set(AuthRouteLoader::class, new AuthRouteLoader(false, false, $linking, $registration));
    $loader = new PhpFileLoader(new FileLocator(dirname(__DIR__) . '/config'));
    new LoaderResolver([$loader, new ContainerLoader($container), new AttributeRouteControllerLoader()]);
    $routes = $loader->load('routes.php');

    foreach ($routeFlags as $name => $flags) {
        check(($routes->get($name) !== null) === $flags[$index], sprintf('Unexpected route availability for "%s".', $name));
    }
    check($routes->get('user-register') !== null && $routes->get('user-login') !== null, 'Passkey flags hid password authentication.');
}

$request = new Request();
$request->setSession(new Session(new MockArraySessionStorage()));
$tokens = new TokenStorage();
$recent = new RecentFullAuthentication($tokens);
$user = new TestUser();
$token = new UsernamePasswordToken($user, 'main', $user->getRoles());
$tokens->setToken($token);
check(!$recent->isRecent($request), 'A full token without a freshness marker was accepted.');
$recent->record($token);
check($recent->isRecent($request), 'Fresh full authentication was rejected.');
check(!$recent->isRecent(new Request()), 'A recent marker was accepted on a request without a session.');

$restored = unserialize(serialize($token));
$tokens->setToken($restored);
check($recent->isRecent($request), 'The marker was lost when Symfony serialized the token.');
$restored->setAttribute('dv_auth.full_authentication_at', time() - 601);
check(!$recent->isRecent($request), 'An expired marker was accepted.');
$restored->setAttribute('dv_auth.full_authentication_at', time() + 60);
check(!$recent->isRecent($request), 'A future marker was accepted.');

foreach ([
    new RememberMeToken($user, 'main'),
    new SwitchUserToken($user, 'main', $user->getRoles(), $token),
] as $restrictedToken) {
    $tokens->setToken($restrictedToken);
    $recent->record($restrictedToken);
    check(!$restrictedToken->hasAttribute('dv_auth.full_authentication_at'), 'An ineligible token was marked recent.');
    $restrictedToken->setAttribute('dv_auth.full_authentication_at', time());
    check(!$recent->isRecent($request), 'A recent marker was accepted on a remember-me or impersonation token.');
}

$rememberMe = new class implements RememberMeHandlerInterface {
    public int $created = 0;

    public function createRememberMeCookie(UserInterface $user): void
    {
        ++$this->created;
    }

    public function consumeRememberMeCookie(RememberMeDetails $rememberMeDetails): UserInterface
    {
        throw new \LogicException('Unexpected remember-me cookie.');
    }

    public function clearRememberMeCookie(): void
    {
    }
};
$stack = new RequestStack();
$stack->push($request);
$session = $request->getSession();
$session->set('target', '/account');
$sessionId = $session->getId();
$request->cookies->set($session->getName(), $sessionId);
$csrf = new SessionTokenStorage($stack);
$csrf->setToken('account', 'old-token');
$login = new ProgrammaticLogin(
    $tokens,
    $rememberMe,
    new UserChecker(),
    'main',
    $recent,
    $stack,
    new SessionAuthenticationStrategy(SessionAuthenticationStrategy::MIGRATE, $csrf),
);
$login->authenticate($user, rememberMe: true);
check(!$recent->isRecent($request) && $rememberMe->created === 1, 'Programmatic login implicitly marked authentication as recent.');
check($session->getId() === $sessionId, 'Session handling changed for existing programmatic login callers.');
$login->authenticate($user, recentAuthentication: true);
check($recent->isRecent($request) && $rememberMe->created === 1, 'An explicitly verified programmatic login was not marked recent.');
check($session->getId() !== $sessionId && $session->get('target') === '/account', 'An explicitly verified programmatic login did not migrate the session.');
check(!$csrf->hasToken('account'), 'An explicitly verified programmatic login retained a CSRF token from the previous session.');
$user->loginAllowed = false;
expectException(UserNotFoundException::class, fn () => $login->authenticate($user, recentAuthentication: true), 'Programmatic login accepted a blocked account.');

echo "Passkey security checks passed.\n";
