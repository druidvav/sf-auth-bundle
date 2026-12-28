<?php

namespace Druidvav\AuthBundle\Tests;

use Druidvav\AuthBundle\Contract\BadgeProviderInterface;
use Druidvav\AuthBundle\Security\BadgeAuthenticator;
use Druidvav\AuthBundle\Security\LoginTarget;
use SensitiveParameter;
use Symfony\Bundle\SecurityBundle\Security;
use Symfony\Component\DependencyInjection\Container;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpFoundation\Session\Session;
use Symfony\Component\HttpFoundation\Session\Storage\MockArraySessionStorage;
use Symfony\Component\RateLimiter\RateLimiterFactory;
use Symfony\Component\RateLimiter\Storage\InMemoryStorage;
use Symfony\Component\Routing\Generator\UrlGenerator;
use Symfony\Component\Routing\RequestContext;
use Symfony\Component\Routing\Route;
use Symfony\Component\Routing\RouteCollection;
use Symfony\Component\Security\Core\Authentication\AuthenticationTrustResolver;
use Symfony\Component\Security\Core\Authentication\Token\RememberMeToken;
use Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorage;
use Symfony\Component\Security\Core\Authentication\Token\UsernamePasswordToken;
use Symfony\Component\Security\Core\Authorization\AccessDecisionManager;
use Symfony\Component\Security\Core\Authorization\AuthorizationChecker;
use Symfony\Component\Security\Core\Authorization\Voter\AuthenticatedVoter;
use Symfony\Component\Security\Core\Authorization\Voter\RoleVoter;
use Symfony\Component\Security\Core\Exception\BadCredentialsException;
use Symfony\Component\Security\Core\Exception\InvalidCsrfTokenException;
use Symfony\Component\Security\Core\Exception\TooManyLoginAttemptsAuthenticationException;
use Symfony\Component\Security\Core\User\UserInterface;
use Symfony\Component\Security\Csrf\CsrfTokenManager;
use Symfony\Component\Security\Csrf\TokenStorage\SessionTokenStorage;
use Symfony\Component\Security\Http\Authenticator\Passport\Badge\RememberMeBadge;
use Symfony\Component\Security\Http\Authenticator\Passport\Badge\UserBadge;
use Symfony\Component\Security\Http\Event\CheckPassportEvent;
use Symfony\Component\Security\Http\EventListener\CsrfProtectionListener;

require __DIR__ . '/bootstrap.php';

$user = new TestUser();
$provider = new class ($user) implements BadgeProviderInterface {
    public const string CODE = 'credential_+= token';
    public int $attempts = 0;

    public function __construct(private readonly UserInterface $user)
    {
    }

    public function findUserByBadge(#[SensitiveParameter] string $badge): ?UserInterface
    {
        ++$this->attempts;

        return $badge === self::CODE ? $this->user : null;
    }
};
$tokens = new TokenStorage();
$authorization = new AuthorizationChecker($tokens, new AccessDecisionManager([
    new AuthenticatedVoter(new AuthenticationTrustResolver()),
    new RoleVoter(),
]));
$container = new Container();
$container->set('security.token_storage', $tokens);
$routes = new RouteCollection();
$routes->add('user-login', new Route('/login'));
$routes->add('home', new Route('/'));
$router = new UrlGenerator($routes, new RequestContext());
$authenticator = new BadgeAuthenticator(
    $provider,
    new RateLimiterFactory(['id' => 'badge_login', 'policy' => 'fixed_window', 'limit' => 10, 'interval' => '1 minute'], new InMemoryStorage()),
    new LoginTarget(),
    new Security($container),
    $router,
    'home',
);

$request = Request::create('https://example.com/login/badge', 'POST', server: ['REMOTE_ADDR' => '192.0.2.10']);
$request->attributes->set('_route', BadgeAuthenticator::ROUTE);
$request->setSession(new Session(new MockArraySessionStorage()));
$stack = new RequestStack();
$stack->push($request);
$csrf = new CsrfTokenManager(null, new SessionTokenStorage($stack));
$csrfValue = $csrf->getToken(BadgeAuthenticator::CSRF_TOKEN_ID)->getValue();
$csrfListener = new CsrfProtectionListener($csrf);
check($authenticator->supports($request) && $authenticator->isInteractive(), 'Badge login did not support the POST route.');
$request->setMethod('GET');
check(!$authenticator->supports($request), 'Badge login accepted a GET request.');
$request->setMethod('POST');

$request->request->add(['_badge' => $provider::CODE, '_csrf_token' => 'invalid']);
$passport = $authenticator->authenticate($request);
expectException(InvalidCsrfTokenException::class, fn () => $csrfListener->checkPassport(new CheckPassportEvent($authenticator, $passport)), 'Badge login accepted invalid CSRF.');
expectException(InvalidCsrfTokenException::class, fn () => $passport->getUser(), 'Badge login called the provider before CSRF validation.');
check($provider->attempts === 0 && !$request->request->has('_badge'), 'Invalid CSRF retained or submitted the badge credential.');

foreach ([null, [], '', "credential\n", 'https://example.com/#badge=', 'https://example.com/#badge=%ZZ', 'https://example.com/#badge=%0A'] as $invalid) {
    $request->request->add(['_badge' => $invalid, '_csrf_token' => $csrfValue]);
    expectException(BadCredentialsException::class, fn () => $authenticator->authenticate($request), 'Badge login accepted malformed input.');
    check(!$request->request->has('_badge'), 'Invalid badge credential remained in the request.');
}

foreach ([$provider::CODE, 'https://example.net/login?other=1#badge=' . rawurlencode($provider::CODE)] as $input) {
    $request->request->add(['_badge' => $input, '_csrf_token' => $csrfValue]);
    $passport = $authenticator->authenticate($request);
    $hash = hash('sha256', $provider::CODE);
    check($passport->getBadge(UserBadge::class)->getUserIdentifier() === $hash, 'The passport must identify badge credentials by hash.');
    check(!$passport->hasBadge(RememberMeBadge::class), 'Badge login must not create a remember-me cookie.');
    check(!$request->request->has('_badge'), 'Badge credential remained in request parameters.');
    $csrfListener->checkPassport(new CheckPassportEvent($authenticator, $passport));
    $token = $authenticator->createToken($passport, 'main');
    check($token instanceof RememberMeToken && $token->getUser() === $user && $token->getFirewallName() === 'main', 'Badge login did not create a Symfony remember-me token.');
    $tokens->setToken(unserialize(serialize($token)));
    check($authorization->isGranted('IS_AUTHENTICATED_REMEMBERED'), 'Symfony did not grant remembered access to a badge session.');
    check(!$authorization->isGranted('IS_AUTHENTICATED_FULLY'), 'Symfony granted full access to a badge session.');
    check($authorization->isGranted('ROLE_USER'), 'Symfony did not grant the user role to a badge session.');
    $tokens->setToken(null);
    check($token->getAttribute(BadgeAuthenticator::TOKEN_HASH) === $hash, 'The token must carry the hash of the extracted code.');
    check(!str_contains(serialize($token), $provider::CODE), 'The session token retained the plaintext credential.');
}

$request->request->set('_target_path', 'https://elsewhere.example/path');
$request->getSession()->set('_security.main.target_path', '/account');
$response = $authenticator->onAuthenticationSuccess($request, $token, 'main');
check($response->getStatusCode() === Response::HTTP_SEE_OTHER && $response->getTargetUrl() === '/account#', 'Badge login did not safely redirect to the saved target.');
check(!$request->getSession()->has('_security.main.target_path'), 'Badge login retained the consumed target.');
$response = $authenticator->onAuthenticationSuccess($request, $token, 'main');
check($response->getTargetUrl() === '/#', 'An unsafe explicit target bypassed the fallback route.');
$request->request->set('_target_path', '/account#settings');
check($authenticator->onAuthenticationSuccess($request, $token, 'main')->getTargetUrl() === '/account#settings', 'An ordinary target fragment was removed.');
$request->request->set('_target_path', '/account#badge=fixture');
check($authenticator->onAuthenticationSuccess($request, $token, 'main')->getTargetUrl() === '/account#', 'The redirect retained a badge credential in the fragment.');


$request->request->set('_badge', $provider::CODE);
expectException(TooManyLoginAttemptsAuthenticationException::class, fn () => $authenticator->authenticate($request), 'Badge login did not enforce a per-IP limit.');
$response = $authenticator->onAuthenticationFailure($request, new TooManyLoginAttemptsAuthenticationException());
check($response->getStatusCode() === Response::HTTP_SEE_OTHER && $response->getTargetUrl() === '/login#', 'Badge authentication failure did not redirect to login.');
check($request->getSession()->getFlashBag()->get('badge_error') === ['badge.too_many_attempts'], 'Badge throttling did not provide the translated flash key.');

$request->server->set('REMOTE_ADDR', '192.0.2.11');
$request->request->set('_badge', 'unknown credential');
$passport = $authenticator->authenticate($request);
$csrfListener->checkPassport(new CheckPassportEvent($authenticator, $passport));
expectException(BadCredentialsException::class, fn () => $passport->getUser(), 'Badge login accepted a credential rejected by the provider.');
$authenticator->onAuthenticationFailure($request, new BadCredentialsException());
check($request->getSession()->getFlashBag()->get('badge_error') === ['badge.invalid'], 'Badge provider rejection did not provide the translated flash key.');

$passwordToken = new UsernamePasswordToken($user, 'main', $user->getRoles());
$tokens->setToken($passwordToken);
$request->request->set('_badge', $provider::CODE);
expectException(BadCredentialsException::class, fn () => $authenticator->authenticate($request), 'Badge login accepted an already authenticated user.');
$response = $authenticator->onAuthenticationFailure($request, new BadCredentialsException());
check($response->getTargetUrl() === '/#' && $tokens->getToken() === $passwordToken, 'Badge login interrupted the existing authenticated session.');
check($provider->attempts === 3, 'The badge provider was invoked for an invalid or throttled request.');
check($authorization->isGranted('IS_AUTHENTICATED_FULLY'), 'Symfony did not grant full access to a password session.');

echo "Badge login checks passed.\n";
