<?php

namespace Druidvav\AuthBundle\Tests;

use Druidvav\AuthBundle\Controller\OAuthController;
use ReflectionClass;
use ReflectionMethod;
use Symfony\Component\DependencyInjection\Container;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\HttpFoundation\Session\Session;
use Symfony\Component\HttpFoundation\Session\Storage\MockArraySessionStorage;
use Symfony\Component\HttpKernel\Exception\NotFoundHttpException;
use Symfony\Component\Routing\Exception\MethodNotAllowedException;
use Symfony\Component\Routing\Matcher\UrlMatcher;
use Symfony\Component\Routing\RequestContext;
use Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorage;
use Symfony\Component\Security\Core\Exception\AccessDeniedException;
use Symfony\Component\Security\Core\Exception\InvalidCsrfTokenException;
use Symfony\Component\Security\Csrf\CsrfTokenManager;
use Symfony\Component\Security\Csrf\TokenStorage\SessionTokenStorage;
use Symfony\Component\Security\Http\Attribute\IsGranted;

require __DIR__ . '/bootstrap.php';

$context = new RequestContext();
$matcher = new UrlMatcher(loadAuthRoutes(oauth: true), $context);
$requests = new RequestStack();
$sessionRequest = new Request();
$sessionRequest->setSession(new Session(new MockArraySessionStorage()));
$requests->push($sessionRequest);
$csrf = new CsrfTokenManager(storage: new SessionTokenStorage($requests));

$container = new Container();
$container->set('security.csrf.token_manager', $csrf);
$container->set('security.token_storage', new TokenStorage());
// Only the controller's CSRF and user guards should run in these calls.
$controller = (new ReflectionClass(OAuthController::class))->newInstanceWithoutConstructor();
$controller->setContainer($container);

foreach ([
    ['oauthLink', 'google', '/oauth/google/link', 'user-oauth-link', 'oauth-link-google', 'oauth-link-apple', AccessDeniedException::class],
    ['removeOAuthLink', '007', '/unlink/007', 'user-oauth-unlink', 'oauth-unlink-007', 'oauth-unlink-7', NotFoundHttpException::class],
] as [$action, $argument, $path, $routeName, $tokenId, $otherTokenId, $userGuard]) {
    $context->setMethod('GET');
    expectException(MethodNotAllowedException::class, fn () => $matcher->match($path), "$routeName accepted GET.");
    $context->setMethod('POST');
    check($matcher->match($path)['_route'] === $routeName, "$routeName did not accept POST.");

    $method = new ReflectionMethod(OAuthController::class, $action);
    $attributes = $method->getAttributes(IsGranted::class);
    check(count($attributes) === 1 && $attributes[0]->newInstance()->attribute === 'IS_AUTHENTICATED_FULLY', "$routeName did not require full authentication.");

    $token = $csrf->getToken($tokenId)->getValue();
    $otherToken = $csrf->getToken($otherTokenId)->getValue();
    foreach ([
        Request::create($path, 'POST'),
        Request::create($path, 'POST', ['_token' => 'invalid']),
        Request::create($path, 'POST', ['_token' => [$token]]),
        Request::create($path, 'POST', ['_token' => $otherToken]),
        new Request(query: ['_token' => $token], server: ['REQUEST_METHOD' => 'POST']),
    ] as $request) {
        expectException(InvalidCsrfTokenException::class, fn () => $controller->$action($argument, $request), "$routeName reached its user guard without the correct payload token.");
    }

    $valid = Request::create($path, 'POST', ['_token' => $token]);
    expectException($userGuard, fn () => $controller->$action($argument, $valid), "$routeName rejected the correct payload token before its user guard.");
}

echo "OAuth HTTP checks passed.\n";
