<?php

namespace Druidvav\AuthBundle\Tests;

use Druidvav\AuthBundle\Controller\LoginController;
use Druidvav\AuthBundle\OAuth\OAuthProviders;
use Druidvav\AuthBundle\Security\LoginTarget;
use Symfony\Bundle\SecurityBundle\Security;
use Symfony\Component\DependencyInjection\Container;
use Symfony\Component\DependencyInjection\ServiceLocator;
use Symfony\Component\EventDispatcher\EventDispatcher;
use Symfony\Component\HttpFoundation\RedirectResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\HttpFoundation\Session\Session;
use Symfony\Component\HttpFoundation\Session\Storage\MockArraySessionStorage;
use Symfony\Component\Routing\Exception\MethodNotAllowedException;
use Symfony\Component\Routing\Exception\ResourceNotFoundException;
use Symfony\Component\Routing\Generator\UrlGenerator;
use Symfony\Component\Routing\Matcher\UrlMatcher;
use Symfony\Component\Routing\RequestContext;
use Symfony\Component\Routing\Route;
use Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorage;
use Symfony\Component\Security\Core\Authentication\Token\UsernamePasswordToken;
use Symfony\Component\Security\Core\Exception\AccessDeniedException;
use Symfony\Component\Security\Core\Exception\BadCredentialsException;
use Symfony\Component\Security\Csrf\CsrfTokenManager;
use Symfony\Component\Security\Csrf\TokenStorage\SessionTokenStorage;
use Symfony\Component\Security\Http\Authentication\AuthenticationUtils;
use Symfony\Component\Security\Http\Event\LogoutEvent;
use Symfony\Component\Security\Http\SecurityRequestAttributes;
use Symfony\Component\Translation\Loader\YamlFileLoader;
use Symfony\Component\Translation\Translator;
use Twig\Environment;
use Twig\Loader\ArrayLoader;
use Twig\Loader\ChainLoader;
use Twig\Loader\FilesystemLoader;
use Twig\TwigFilter;
use Twig\TwigFunction;

require __DIR__ . '/bootstrap.php';

$routes = loadAuthRoutes();
foreach (['/user', '/hy/user'] as $prefix) {
    $collection = clone $routes;
    $collection->addPrefix($prefix);
    $context = new RequestContext();
    $matcher = new UrlMatcher($collection, $context);
    check($matcher->match($prefix . '/login')['_route'] === 'user-login', 'Login GET could not be matched.');
    check($matcher->match($prefix . '/logout')['_route'] === 'user-logout', 'Logout GET could not be matched.');
    expectException(MethodNotAllowedException::class, fn () => $matcher->match($prefix . '/check'), 'Login check accepted GET.');
    expectException(MethodNotAllowedException::class, fn () => $matcher->match($prefix . '/switch-account'), 'Account switch accepted GET.');

    $context->setMethod('POST');
    check($matcher->match($prefix . '/check')['_route'] === 'user-login-check', 'Login check POST could not be matched.');
    check($matcher->match($prefix . '/switch-account')['_route'] === 'user-switch-account', 'Account switch POST could not be matched.');
}

$oauthRoutes = loadAuthRoutes(oauth: true, passkeyLinking: true);
$oauthMatcher = new UrlMatcher($oauthRoutes, new RequestContext());
check($oauthMatcher->match('/oauth/google')['_route'] === 'user-oauth-redirect', 'OAuth redirect route could not be matched.');
check($oauthMatcher->match('/connect/apple/complete')['_route'] === 'user-oauth-link-complete', 'Apple link completion route could not be matched.');
check($oauthRoutes->get('user-switch-account') !== null, 'Enabling OAuth removed the account switch.');
expectException(ResourceNotFoundException::class, fn () => (new UrlMatcher($routes, new RequestContext()))->match('/oauth/google'), 'Disabled OAuth redirect could be matched.');

$withoutRegistration = loadAuthRoutes(oauth: true, passkeyLinking: true, registrationEnabled: false);
check(array_keys($withoutRegistration->all()) === array_keys(array_diff_key($oauthRoutes->all(), [
    'user-register' => true,
    'user-register-result' => true,
])), 'Disabling registration did not remove only the registration routes.');
$disabledMatcher = new UrlMatcher($withoutRegistration, new RequestContext());
expectException(ResourceNotFoundException::class, fn () => $disabledMatcher->match('/register'), 'Disabled password registration URL was reachable.');
expectException(ResourceNotFoundException::class, fn () => $disabledMatcher->match('/register/success'), 'Disabled registration result URL was reachable.');

$routes = $oauthRoutes;
$routes->addPrefix('/{_locale}/user');
$routes->add('home', new Route('/{_locale}'));
$context = new RequestContext();
$context->setParameter('_locale', 'hy');
$router = new UrlGenerator($routes, $context);

$requests = new RequestStack();
$tokenStorage = new TokenStorage();
$authorization = new class {
    public bool $fullyAuthenticated = false;
    public bool $remembered = false;

    public function isGranted(string $attribute): bool
    {
        return match ($attribute) {
            'IS_AUTHENTICATED_FULLY' => $this->fullyAuthenticated,
            'IS_AUTHENTICATED_REMEMBERED' => $this->remembered,
        };
    }
};
$csrf = new CsrfTokenManager(storage: new SessionTokenStorage($requests));
$container = new Container();
$container->set('request_stack', $requests);
$container->set('security.authorization_checker', $authorization);
$container->set('security.token_storage', $tokenStorage);
$container->set('router', $router);
$container->set('security.csrf.token_manager', $csrf);

$dispatcher = new EventDispatcher();
$dispatcher->addListener(LogoutEvent::class, static function (LogoutEvent $event): void {
    $event->getRequest()->getSession()->invalidate();
    $response = new RedirectResponse('/logout-default');
    $response->headers->clearCookie('REMEMBERME');
    $event->setResponse($response);
});
$dispatchers = new Container();
$dispatchers->set('public', $dispatcher);
$container->set('security.firewall.event_dispatcher_locator', $dispatchers);
$container->set('security.firewall.map', new class {
    public function getFirewallConfig(Request $request): object
    {
        return new class {
            public function getName(): string
            {
                return 'public';
            }
        };
    }
});

$filesystem = new FilesystemLoader();
$filesystem->addPath(dirname(__DIR__) . '/templates', 'DvAuth');
$twig = new Environment(new ChainLoader([
    new ArrayLoader(['skeleton.twig' => '{% block body %}{% endblock %}']),
    $filesystem,
]), ['strict_variables' => true]);
$templateRouter = $router;
$twig->addFunction(new TwigFunction('path', function (string $route, array $parameters = []) use (&$templateRouter): string {
    return $templateRouter->generate($route, $parameters);
}));
$twig->addFunction(new TwigFunction('csrf_token', fn (string $id) => $csrf->getToken($id)->getValue()));
$translator = new Translator('hy');
$translator->addLoader('yaml', new YamlFileLoader());
$translator->addResource('yaml', dirname(__DIR__) . '/translations/auth.hy.yml', 'hy', 'auth');
$twig->addFilter(new TwigFilter('trans', $translator->trans(...)));
$user = new TestUser();
$twig->addGlobal('app', ['user' => $user]);
$container->set('twig', $twig);

$target = new LoginTarget('public');
$security = new Security($container);
$authenticationUtils = new AuthenticationUtils($requests);
$controller = new LoginController($target, $authenticationUtils, $security, $translator, 'home');
$controller->setContainer($container);

$session = new Session(new MockArraySessionStorage());
$login = Request::create('/hy/user/login?_target_path=/hy/app-profile/v1/auth/complete/fixture');
$login->setSession($session);
$login->attributes->set(SecurityRequestAttributes::LAST_USERNAME, 'fixture@example.com');
$requests->push($login);
$html = $controller->login($login)->getContent();
check(str_contains($html, 'fixture@example.com') && str_contains($html, 'name="_remember_me"'), 'Login omitted the last username or remember-me controls.');
check(str_contains($html, '/hy/user/register'), 'Anonymous login omitted the registration link.');
check(!str_contains($html, 'name="_target_path"') && !str_contains($html, '/user/switch-account'), 'Anonymous login rendered a raw target or a switch button.');
check($target->peek($login) === '/hy/app-profile/v1/auth/complete/fixture', 'Login lost the mobile continuation.');

check(!str_contains($html, 'btn-google') && !str_contains($html, 'btn-apple'), 'Login without OAuth rendered provider buttons.');

foreach ([[], ['google'], ['apple'], ['google', 'apple']] as $providers) {
    $providerFactory = static fn () => throw new \RuntimeException('Login must not instantiate OAuth providers.');
    $oauthServices = array_fill_keys([...$providers, 'unsupported'], $providerFactory);
    $oauthController = new LoginController($target, $authenticationUtils, $security, $translator, 'home', oauthProviders: new OAuthProviders(new ServiceLocator($oauthServices)));
    $oauthController->setContainer($container);
    $oauthHtml = $oauthController->login($login)->getContent();

    check(str_contains($oauthHtml, 'btn-google') === in_array('google', $providers, true), 'Google button did not follow OAuth configuration.');
    check(str_contains($oauthHtml, 'btn-apple') === in_array('apple', $providers, true), 'Apple button did not follow OAuth configuration.');
    check(!str_contains($oauthHtml, 'btn-unsupported'), 'Login rendered a button for an unsupported OAuth provider.');
    if (in_array('google', $providers, true)) {
        check(str_contains($oauthHtml, '/hy/user/oauth/google') && str_contains($oauthHtml, 'fa-google') && str_contains($oauthHtml, 'Մուտք գործել Google-ով'), 'Google button did not keep its route, icon or translated label.');
    }
    if (in_array('apple', $providers, true)) {
        check(str_contains($oauthHtml, '/hy/user/oauth/apple') && str_contains($oauthHtml, 'fa-apple') && str_contains($oauthHtml, 'Մուտք գործել Apple-ով'), 'Apple button did not keep its route, icon or translated label.');
    }
    check(!str_contains($oauthHtml, 'data-passkey-start'), 'Disabled passkey button was rendered.');

    $withPasskey = new LoginController(
        $target, $authenticationUtils, $security, $translator, 'home',
        oauthProviders: new OAuthProviders(new ServiceLocator($oauthServices)),
        passkeyLogin: true,
    );
    $withPasskey->setContainer($container);
    $document = new \DOMDocument();
    $document->loadHTML($withPasskey->login($login)->getContent(), LIBXML_NOERROR);
    $xpath = new \DOMXPath($document);
    check($xpath->query('//div[@data-passkey]/a')->length === count($providers), 'Passkey and OAuth buttons must share a group.');
    check($xpath->query('//div[@data-passkey]/button[@data-passkey-start]/i[contains(@class, "fa-key")]')->length === 1, 'Missing passkey button or key icon.');
}

$withoutRegistration->addPrefix('/{_locale}/user');
$templateRouter = new UrlGenerator($withoutRegistration, $context);
$withoutRegistrationController = new LoginController(
    $target, $authenticationUtils, $security, $translator, 'home',
    passkeyLogin: true,
    registrationEnabled: false,
);
$withoutRegistrationController->setContainer($container);
$html = $withoutRegistrationController->login($login)->getContent();
check(!str_contains($html, '/hy/user/register'), 'Disabled signup was linked on the login page.');
check(str_contains($html, '/hy/user/password-reset'), 'Disabled signup hid account recovery on the login page.');
check(str_contains($html, 'data-passkey-start'), 'Disabled signup hid passkey login.');

$withoutEmailRoutes = loadAuthRoutes(oauth: true, passkeyLinking: true, emailEnabled: false);
$withoutEmailRoutes->addPrefix('/{_locale}/user');
$templateRouter = new UrlGenerator($withoutEmailRoutes, $context);
$withoutEmailController = new LoginController(
    $target, $authenticationUtils, $security, $translator, 'home',
    passkeyLogin: true,
    emailEnabled: false,
);
$withoutEmailController->setContainer($container);
$html = $withoutEmailController->login($login)->getContent();
check(!str_contains($html, '/hy/user/register') && !str_contains($html, '/hy/user/password-reset'),
    'Login showed signup or password reset with mail disabled.',
);
check(str_contains($html, 'name="_password"') && str_contains($html, 'data-passkey-start'),
    'Login lost password or passkey authentication with mail disabled.',
);
$templateRouter = $router;

$authorization->remembered = true;
$login->attributes->set(SecurityRequestAttributes::AUTHENTICATION_ERROR, new BadCredentialsException('<script>fixture</script>'));
$html = $controller->login($login)->getContent();
check(str_contains($html, $user->email) && str_contains($html, 'readonly'), 'Remembered login did not display a fixed email.');
check(str_contains($html, 'Invalid credentials.') && !str_contains($html, '<script>fixture</script>'), 'Remembered login did not display the safe authentication error.');
check(str_contains($html, '/hy/user/switch-account'), 'Remembered login does not offer account switching.');
check(!str_contains($html, '/hy/user/register'), 'Remembered login offered registration.');
$requests->pop();

$tokenStorage->setToken(new UsernamePasswordToken($user, 'public', $user->getRoles()));
$switch = Request::create('/hy/user/switch-account', 'POST', ['_token' => 'invalid']);
$switch->setSession($session);
$requests->push($switch);
expectException(AccessDeniedException::class, fn () => $controller->switchAccount($switch), 'Account switching accepted an invalid CSRF token.');
check($tokenStorage->getToken() !== null, 'Invalid switching logged the user out.');
$switch->request->set('_token', $csrf->getToken('switch-account')->getValue());
$authorization->remembered = false;
expectException(AccessDeniedException::class, fn () => $controller->switchAccount($switch), 'Anonymous switching logged out an account.');
$authorization->remembered = true;
$response = $controller->switchAccount($switch);
check($response->getTargetUrl() === '/hy/user/login?_target_path=/hy/app-profile/v1/auth/complete/fixture', 'Switching lost the localized login and mobile continuation.');
check($tokenStorage->getToken() === null && $response->headers->getCookies()[0]->getName() === 'REMEMBERME', 'Switching discarded Symfony logout effects.');
check($target->peek($switch) === null, 'The previous session target survived logout.');
$requests->pop();

$authorization->fullyAuthenticated = true;
check($controller->login($login)->getTargetUrl() === '/hy/app-profile/v1/auth/complete/fixture', 'An authenticated user was not sent to the mobile continuation.');
$login->query->remove('_target_path');
check($controller->login($login)->getTargetUrl() === '/hy', 'The continuation was not consumed before the fallback.');
$login->query->set('reauthenticate', '1');
check($withPasskey->login($login)->getTargetUrl() === '/hy', 'A fully authenticated user could reopen the passkey login form through the old reauthenticate parameter.');

echo "Login HTTP routes, rendering and account switching passed.\n";
