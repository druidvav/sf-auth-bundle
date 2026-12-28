<?php

namespace Druidvav\AuthBundle\Tests;

use Druidvav\AuthBundle\Controller\RecoveryController;
use Druidvav\AuthBundle\Form\PasswordResetForm;
use Druidvav\AuthBundle\Form\PasswordResetRequestForm;
use Druidvav\AuthBundle\Recovery\AccountRecovery;
use Druidvav\AuthBundle\Recovery\RecoveryLimiter;
use Druidvav\AuthBundle\Recovery\SignedAccountLinkResponseListener;
use Druidvav\AuthBundle\Security\BadgeAuthenticator;
use Psr\Log\NullLogger;
use ReflectionClass;
use ReflectionMethod;
use Symfony\Component\DependencyInjection\Container;
use Symfony\Component\Form\Extension\Csrf\CsrfExtension;
use Symfony\Component\Form\Extension\HttpFoundation\HttpFoundationExtension;
use Symfony\Component\Form\Extension\Validator\ValidatorExtension;
use Symfony\Component\Form\Forms;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpFoundation\Session\Session;
use Symfony\Component\HttpFoundation\Session\Storage\MockArraySessionStorage;
use Symfony\Component\HttpKernel\Event\ControllerArgumentsEvent;
use Symfony\Component\HttpKernel\Event\ResponseEvent;
use Symfony\Component\HttpKernel\HttpKernelInterface;
use Symfony\Component\Routing\Exception\MethodNotAllowedException;
use Symfony\Component\Routing\Exception\ResourceNotFoundException;
use Symfony\Component\Routing\Generator\UrlGenerator;
use Symfony\Component\Routing\Matcher\UrlMatcher;
use Symfony\Component\Routing\RequestContext;
use Symfony\Component\Security\Core\Authentication\AuthenticationTrustResolver;
use Symfony\Component\Security\Core\Authentication\Token\RememberMeToken;
use Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorage;
use Symfony\Component\Security\Core\Authorization\AccessDecisionManager;
use Symfony\Component\Security\Core\Authorization\AuthorizationChecker;
use Symfony\Component\Security\Core\Authorization\Voter\AuthenticatedVoter;
use Symfony\Component\Security\Core\Exception\InvalidCsrfTokenException;
use Symfony\Component\Security\Csrf\CsrfTokenManager;
use Symfony\Component\Security\Csrf\SameOriginCsrfTokenManager;
use Symfony\Component\Security\Csrf\TokenStorage\SessionTokenStorage;
use Symfony\Component\Security\Http\Attribute\IsCsrfTokenValid;
use Symfony\Component\Security\Http\Attribute\IsGranted;
use Symfony\Component\Security\Http\EventListener\IsCsrfTokenValidAttributeListener;
use Symfony\Component\Translation\Translator;
use Symfony\Component\Validator\Validation;

require __DIR__ . '/bootstrap.php';

$routes = loadAuthRoutes();

foreach (['/user', '/hy/user'] as $prefix) {
    $collection = clone $routes;
    $collection->addPrefix($prefix);
    $context = new RequestContext();
    $matcher = new UrlMatcher($collection, $context);

    check($matcher->match($prefix . '/password-reset')['_route'] === 'user-password-reset', 'Restore request GET could not be matched.');
    check($matcher->match($prefix . '/password-reset/15/token')['_route'] === 'user-password-set', 'Existing restore links could not be matched.');
    check($matcher->match($prefix . '/confirm/15/token')['_route'] === 'user-confirm', 'Existing activation links could not be matched.');
    expectException(MethodNotAllowedException::class, fn () => $matcher->match($prefix . '/confirm/resend'), 'Resend accepted GET.');

    expectException(ResourceNotFoundException::class, fn () => $matcher->match($prefix . '/password-reset/abc/token'), 'Restore accepted a nonnumeric account ID.');
    expectException(ResourceNotFoundException::class, fn () => $matcher->match($prefix . '/confirm/abc/token'), 'Activation accepted a nonnumeric account ID.');

    $context->setMethod('POST');
    check($matcher->match($prefix . '/confirm/resend')['_route'] === 'user-confirm-resend', 'Resend POST could not be matched.');
    check($matcher->match($prefix . '/password-reset')['_route'] === 'user-password-reset', 'Restore request POST could not be matched.');
    check($matcher->match($prefix . '/password-reset/15/token')['_route'] === 'user-password-set', 'Restore password POST could not be matched.');
}

$kernel = new class implements HttpKernelInterface {
    public function handle(Request $request, int $type = self::MAIN_REQUEST, bool $catch = true): Response
    {
        throw new \LogicException('This fixture never handles requests.');
    }
};
$listener = new SignedAccountLinkResponseListener();
foreach (['/confirm/15/token', '/password-reset/15/token', '/password-reset'] as $path) {
    $request = Request::create($path);
    $request->attributes->add((new UrlMatcher($routes, new RequestContext()))->match($path));
    $response = new Response(status: Response::HTTP_INTERNAL_SERVER_ERROR);
    $listener(new ResponseEvent($kernel, $request, HttpKernelInterface::MAIN_REQUEST, $response));
    $signed = $path !== '/password-reset';
    check($response->headers->hasCacheControlDirective('no-store') === $signed, 'Unexpected caching policy on account recovery.');
    check($response->headers->get('Referrer-Policy') === ($signed ? 'no-referrer' : null), 'Unexpected referrer policy on account recovery.');
}

$resend = new ReflectionMethod(RecoveryController::class, 'resend');
$csrfAttribute = $resend->getAttributes(IsCsrfTokenValid::class)[0]->newInstance();
check($csrfAttribute->id === 'user-confirm-resend', 'Resend does not enforce its CSRF token.');
check($resend->getAttributes(IsGranted::class)[0]->newInstance()->attribute === 'IS_AUTHENTICATED_REMEMBERED', 'Resend does not enforce authentication.');

$requests = new RequestStack();
$resendCsrf = new SameOriginCsrfTokenManager($requests, tokenIds: ['user-confirm-resend']);
$csrfListener = new IsCsrfTokenValidAttributeListener($resendCsrf);
$token = $resendCsrf->getToken('user-confirm-resend')->getValue();
foreach ([
    ['same-origin', $token, true],
    ['cross-site', $token, false],
    ['same-origin', null, false],
] as [$site, $value, $accepted]) {
    $request = Request::create('https://example.org/user/confirm/resend', 'POST', $value === null ? [] : ['_token' => $value]);
    $request->headers->set('Sec-Fetch-Site', $site);
    $requests->push($request);
    $stub = static fn () => null;
    $event = new ControllerArgumentsEvent($kernel, $stub, [], $request, HttpKernelInterface::MAIN_REQUEST);
    $event->setController($stub, [IsCsrfTokenValid::class => [$csrfAttribute]]);

    if ($accepted) {
        $csrfListener->onKernelControllerArguments($event);
    } else {
        expectException(InvalidCsrfTokenException::class, fn () => $csrfListener->onKernelControllerArguments($event), 'Resend accepted an invalid CSRF request.');
    }

    $requests->pop();
}

$request = new Request();
$request->setSession(new Session(new MockArraySessionStorage()));
$requests->push($request);
$csrf = new CsrfTokenManager(storage: new SessionTokenStorage($requests));
$forms = Forms::createFormFactoryBuilder()
    ->addExtension(new HttpFoundationExtension())
    ->addExtension(new ValidatorExtension(Validation::createValidator()))
    ->addExtension(new CsrfExtension($csrf))
    ->getFormFactory();

$form = $forms->create(PasswordResetRequestForm::class, [], ['csrf_token_id' => 'submit']);
$form->handleRequest(Request::create('/user/password-reset', 'POST', [$form->getName() => ['email' => 'account@example.com']]));
check($form->isSubmitted() && !$form->isValid(), 'A password reset request without a CSRF token was accepted.');

$form = $forms->create(PasswordResetRequestForm::class, [], ['csrf_token_id' => 'submit']);
$form->handleRequest(Request::create('/user/password-reset', 'POST', [
    $form->getName() => ['email' => 'invalid-address', '_token' => $csrf->getToken('submit')->getValue()],
]));
check($form->isSubmitted() && !$form->isValid(), 'An invalid email address was accepted.');

foreach (['password' => true, 'different-password' => false] as $repeat => $valid) {
    $form = $forms->create(PasswordResetForm::class, ['email' => 'account@example.com'], ['csrf_token_id' => 'submit']);
    $form->handleRequest(Request::create('/user/password-reset/15/token', 'POST', [
        $form->getName() => [
            'email' => 'other@example.com',
            'newPassword' => ['first' => 'password', 'second' => $repeat],
            '_token' => $csrf->getToken('submit')->getValue(),
        ],
    ]));
    check($form->isSubmitted() && $form->isValid() === $valid, 'The password repetition constraint did not behave as expected.');
    check($form->getData() === ['email' => 'account@example.com'], 'The reset form mapped a password or changed the displayed email address.');
    if ($valid) {
        check($form->get('newPassword')->getData() === 'password', 'The submitted password was unavailable to the controller.');
    }
}

$storage = new TokenStorage();
$container = new Container();
$container->set('router', new UrlGenerator($routes, new RequestContext()));
$container->set('security.authorization_checker', new AuthorizationChecker($storage, new AccessDecisionManager([
    new AuthenticatedVoter(new AuthenticationTrustResolver()),
])));
$controller = new RecoveryController(
    new ReflectionClass(AccountRecovery::class)->newInstanceWithoutConstructor(),
    new ReflectionClass(RecoveryLimiter::class)->newInstanceWithoutConstructor(),
    new Translator('en'),
    new NullLogger(),
    'home',
);
$controller->setContainer($container);

$user = new TestUser();
$remembered = new RememberMeToken($user, 'main');
$badge = new RememberMeToken($user, 'main');
$badge->setAttribute(BadgeAuthenticator::TOKEN_HASH, hash('sha256', 'fixture'));
foreach ([$remembered, $badge] as $token) {
    $storage->setToken($token);
    foreach (['GET', 'POST'] as $method) {
        $response = $controller->passwordSet(Request::create('/password-reset/15/signed-token', $method), '15', 'signed-token');
        check($response->isRedirect('/login') && $response->getStatusCode() === Response::HTTP_SEE_OTHER, 'Remembered recovery did not redirect to the login page without the signed token.');
    }
}

echo "Recovery HTTP routes, authentication and forms passed.\n";
