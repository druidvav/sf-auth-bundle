<?php

namespace Druidvav\AuthBundle\Tests;

use Doctrine\ORM\EntityManager;
use Druidvav\AuthBundle\Contract\AuthUserInterface;
use Druidvav\AuthBundle\Contract\AuthUserRepositoryInterface;
use Druidvav\AuthBundle\Contract\RegistrationUserInterface;
use Druidvav\AuthBundle\Controller\RegistrationController;
use Druidvav\AuthBundle\Email\AuthMailer;
use Druidvav\AuthBundle\Registration\RegistrationService;
use Druidvav\AuthBundle\Registration\Turnstile;
use Druidvav\AuthBundle\Security\ProgrammaticLogin;
use Psr\Log\NullLogger;
use ReflectionClass;
use Symfony\Bridge\Twig\Extension\FormExtension;
use Symfony\Bridge\Twig\Extension\TranslationExtension;
use Symfony\Bridge\Twig\Form\TwigRendererEngine;
use Symfony\Component\DependencyInjection\Container;
use Symfony\Component\EventDispatcher\EventDispatcher;
use Symfony\Component\Form\Extension\Csrf\CsrfExtension;
use Symfony\Component\Form\Extension\HttpFoundation\HttpFoundationExtension;
use Symfony\Component\Form\Extension\Validator\ValidatorExtension;
use Symfony\Component\Form\FormRenderer;
use Symfony\Component\Form\Forms;
use Symfony\Component\HttpClient\Exception\TimeoutException;
use Symfony\Component\HttpClient\MockHttpClient;
use Symfony\Component\HttpClient\Response\MockResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\HttpFoundation\Session\Session;
use Symfony\Component\HttpFoundation\Session\Storage\MockArraySessionStorage;
use Symfony\Component\PasswordHasher\Hasher\PasswordHasherFactory;
use Symfony\Component\PasswordHasher\Hasher\UserPasswordHasher;
use Symfony\Component\RateLimiter\RateLimiterFactory;
use Symfony\Component\RateLimiter\Storage\InMemoryStorage;
use Symfony\Component\Routing\Exception\ResourceNotFoundException;
use Symfony\Component\Routing\Generator\UrlGenerator;
use Symfony\Component\Routing\Matcher\UrlMatcher;
use Symfony\Component\Routing\RequestContext;
use Symfony\Component\Routing\Route;
use Symfony\Component\Security\Csrf\CsrfTokenManager;
use Symfony\Component\Security\Csrf\TokenStorage\SessionTokenStorage;
use Symfony\Component\Translation\Loader\YamlFileLoader;
use Symfony\Component\Translation\Translator;
use Symfony\Component\Validator\Validation;
use Twig\Environment;
use Twig\Loader\ArrayLoader;
use Twig\Loader\ChainLoader;
use Twig\Loader\FilesystemLoader;
use Twig\RuntimeLoader\FactoryRuntimeLoader;
use Twig\TwigFunction;

require __DIR__ . '/bootstrap.php';

class TestRegistrationUser extends TestUser implements RegistrationUserInterface
{
    private string $fullName = '';

    public function getFullName(): string
    {
        return $this->fullName;
    }

    public function setFullName(string $fullName): self
    {
        $this->fullName = $fullName;

        return $this;
    }
}

$routes = loadAuthRoutes();
$routes->addPrefix('/{_locale}/user');
$routes->add('home', new Route('/{_locale}'));
$context = new RequestContext();
$context->setParameter('_locale', 'ru');
$router = new UrlGenerator($routes, $context);
$matcher = new UrlMatcher($routes, $context);
check($matcher->match('/ru/user/register')['_route'] === 'user-register', 'Registration GET route is missing.');
foreach (['success', 'fail', 'fail-mail'] as $result) {
    check($matcher->match('/ru/user/register/' . $result)['result'] === $result, 'Registration result route is missing.');
}
expectException(ResourceNotFoundException::class, fn () => $matcher->match('/ru/user/register/unknown'), 'An unknown registration result could be matched.');
$context->setMethod('POST');
check($matcher->match('/ru/user/register')['_route'] === 'user-register', 'Registration POST route is missing.');

$authorization = new class {
    public bool $remembered = false;

    public function isGranted(string $attribute): bool
    {
        check($attribute === 'IS_AUTHENTICATED_REMEMBERED', 'The registration signed-in check changed.');

        return $this->remembered;
    }
};
$requests = new RequestStack();
$session = new Session(new MockArraySessionStorage());
$csrf = new CsrfTokenManager(storage: new SessionTokenStorage($requests));
$forms = Forms::createFormFactoryBuilder()
    ->addExtension(new HttpFoundationExtension())
    ->addExtension(new ValidatorExtension(Validation::createValidator()))
    ->addExtension(new CsrfExtension($csrf))
    ->getFormFactory();
$translator = new Translator('ru');
$translator->addLoader('yaml', new YamlFileLoader());
$translator->addResource('yaml', dirname(__DIR__) . '/translations/auth.ru.yml', 'ru', 'auth');

$twigBridge = dirname((new ReflectionClass(FormExtension::class))->getFileName(), 2);
$filesystem = new FilesystemLoader([$twigBridge . '/Resources/views/Form']);
$filesystem->addPath(dirname(__DIR__) . '/templates', 'DvAuth');
$twig = new Environment(new ChainLoader([
    new ArrayLoader(['skeleton.twig' => '{% block body %}{% endblock %}']),
    $filesystem,
]), ['strict_variables' => true]);
$twig->addExtension(new FormExtension($translator));
$twig->addExtension(new TranslationExtension($translator));
$twig->addFunction(new TwigFunction('path', $router->generate(...)));
$twig->addRuntimeLoader(new FactoryRuntimeLoader([
    FormRenderer::class => fn () => new FormRenderer(new TwigRendererEngine(['form_div_layout.html.twig'], $twig), $csrf),
]));

$container = new Container();
$container->set('security.authorization_checker', $authorization);
$container->set('request_stack', $requests);
$container->set('form.factory', $forms);
$container->set('router', $router);
$container->set('twig', $twig);

$repository = new class implements AuthUserRepositoryInterface {
    public int $lookups = 0;

    public function findById(int $id): ?AuthUserInterface
    {
        throw new \LogicException('Unexpected lookup by ID.');
    }

    public function findByEmail(string $email): ?AuthUserInterface
    {
        $this->lookups++;
        check($email === 'account@example.com', 'The service did not receive the mapped email.');

        return new TestRegistrationUser();
    }
};
$service = new RegistrationService(
    $repository,
    (new ReflectionClass(EntityManager::class))->newInstanceWithoutConstructor(),
    new UserPasswordHasher(new PasswordHasherFactory([])),
    new EventDispatcher(),
    (new ReflectionClass(AuthMailer::class))->newInstanceWithoutConstructor(),
    (new ReflectionClass(ProgrammaticLogin::class))->newInstanceWithoutConstructor(),
    $translator,
    new NullLogger(),
);
$limiter = new RateLimiterFactory([
    'id' => 'registration',
    'policy' => 'fixed_window',
    'limit' => 1,
    'interval' => '1 minute',
], new InMemoryStorage());
$controller = new RegistrationController($service, $limiter, $translator, TestRegistrationUser::class, 'home');
$controller->setContainer($container);

$get = Request::create('/ru/user/register');
$get->setSession($session);
$requests->push($get);
$authorization->remembered = true;
check($controller->register($get)->headers->get('Location') === '/ru', 'A signed-in user was not redirected.');
$authorization->remembered = false;
$page = $controller->register($get);
check($page->getStatusCode() === 200 && str_contains($page->getContent(), 'Регистрация'), 'Registration GET did not render its translated page.');
check(str_contains($page->getContent(), 'name="registration_form[newPassword][first]"'), 'Registration did not preserve the submitted field names.');
check(!str_contains($page->getContent(), 'cf-turnstile'), 'Registration rendered Turnstile while disabled.');
check(preg_match('/name="registration_form\[_token\]" value="([^"]+)"/', $page->getContent(), $matches) === 1, 'Registration rendered no CSRF token.');
$token = $matches[1];
$requests->pop();

$valid = [
    'email' => 'ACCOUNT@example.com',
    'fullName' => '',
    'newPassword' => ['first' => 'password', 'second' => 'password'],
    '_token' => $token,
];
foreach ([
    [['email' => ''], '192.0.2.1', 422, 0, ''],
    [['email' => 'a..b@example.com'], '192.0.2.1', 422, 0, ''],
    [['_token' => 'invalid'], '192.0.2.1', 422, 0, ''],
    [['newPassword' => ['first' => '1234567', 'second' => '1234567']], '192.0.2.1', 422, 0, ''],
    [['newPassword' => ['first' => 'password', 'second' => 'other-password']], '192.0.2.1', 422, 0, ''],
    [[], '192.0.2.1', 422, 1, 'Пользователь уже зарегистрирован'],
    [[], '192.0.2.1', 429, 1, 'Слишком много попыток регистрации'],
    [[], '192.0.2.2', 422, 2, 'Пользователь уже зарегистрирован'],
] as [$overrides, $ip, $status, $lookups, $message]) {
    $post = Request::create('/ru/user/register', 'POST', ['registration_form' => $overrides + $valid], server: ['REMOTE_ADDR' => $ip]);
    $post->setSession($session);
    $requests->push($post);
    $response = $controller->register($post);
    check($response->getStatusCode() === $status, 'Registration returned an unexpected status for a submitted form.');
    check($repository->lookups === $lookups, 'Registration did not validate and apply the IP limit before lookup.');
    check(str_contains($response->getContent(), $message), 'Registration failed to render its translated error.');
    $requests->pop();
}

$siteverifyCalls = 0;
$client = new MockHttpClient(function (string $method, string $url, array $options) use (&$siteverifyCalls): MockResponse {
    $siteverifyCalls++;
    check($method === 'POST' && $url === 'https://challenges.cloudflare.com/turnstile/v0/siteverify', 'Turnstile did not use the Siteverify endpoint.');
    check($options['max_redirects'] === 0 && $options['timeout'] > 0 && $options['max_duration'] > 0, 'Siteverify has no redirect or timeout bounds.');
    parse_str($options['body'], $requestBody);
    check(array_keys($requestBody) === ['secret', 'response'] && $requestBody['secret'] === 'test-secret-key', 'Siteverify request did not contain only the secret and response token.');

    $success = ['success' => true, 'action' => 'register', 'hostname' => 'register.example.com'];
    return match ($requestBody['response']) {
        'valid' => new MockResponse(json_encode($success)),
        'rejected' => new MockResponse('{"success":false,"error-codes":["timeout-or-duplicate"]}'),
        'wrong-action' => new MockResponse(json_encode(array_replace($success, ['action' => 'login']))),
        'wrong-host' => new MockResponse(json_encode(array_replace($success, ['hostname' => 'other.example.com']))),
        'invalid-success' => new MockResponse(json_encode(array_replace($success, ['success' => 'true']))),
        'malformed' => new MockResponse('<html>error</html>'),
        'unavailable' => new MockResponse(json_encode($success), ['http_code' => 503]),
        'timeout' => throw new TimeoutException('Siteverify timed out.'),
    };
});
$turnstileController = new RegistrationController(
    $service,
    $limiter,
    $translator,
    TestRegistrationUser::class,
    'home',
    turnstile: new Turnstile($client, 'test-site-key', 'test-secret-key'),
);
$turnstileController->setContainer($container);

$requests->push($get);
$widget = $turnstileController->register($get)->getContent();
$requests->pop();
check(str_contains($widget, 'data-sitekey="test-site-key"') && str_contains($widget, 'data-action="register"'), 'The registration widget has incorrect site key or action.');
check(str_contains($widget, 'data-size="flexible"') && substr_count($widget, '/turnstile/v0/api.js') === 1, 'Registration did not load a single responsive Turnstile widget.');
check(strpos($widget, '<form') < strpos($widget, 'cf-turnstile') && strpos($widget, 'cf-turnstile') < strpos($widget, 'type="submit"'), 'The Turnstile widget was not placed inside the form before submit.');
check(!str_contains($widget, 'test-secret-key') && $siteverifyCalls === 0, 'Rendering Turnstile leaked its secret or called Siteverify.');

foreach ([
    ['valid', ['_token' => 'invalid'], '192.0.2.10', 422, 0, 2, ''],
    ['valid', ['email' => ''], '192.0.2.10', 422, 0, 2, ''],
    [null, [], '192.0.2.10', 422, 0, 2, 'Не удалось пройти проверку безопасности'],
    ['valid', [], '192.0.2.10', 429, 0, 2, 'Слишком много попыток регистрации'],
    [['malformed'], [], '192.0.2.11', 422, 0, 2, 'Не удалось пройти проверку безопасности'],
    [str_repeat('x', 2049), [], '192.0.2.12', 422, 0, 2, 'Не удалось пройти проверку безопасности'],
    ['rejected', [], '192.0.2.13', 422, 1, 2, 'Не удалось пройти проверку безопасности'],
    ['wrong-action', [], '192.0.2.14', 422, 2, 2, 'Не удалось пройти проверку безопасности'],
    ['wrong-host', [], '192.0.2.15', 422, 3, 2, 'Не удалось пройти проверку безопасности'],
    ['invalid-success', [], '192.0.2.16', 422, 4, 2, 'Не удалось пройти проверку безопасности'],
    ['malformed', [], '192.0.2.17', 422, 5, 2, 'Не удалось пройти проверку безопасности'],
    ['unavailable', [], '192.0.2.18', 422, 6, 2, 'Не удалось пройти проверку безопасности'],
    ['timeout', [], '192.0.2.19', 422, 7, 2, 'Не удалось пройти проверку безопасности'],
    ['valid', [], '192.0.2.20', 422, 8, 3, 'Пользователь уже зарегистрирован'],
] as [$challenge, $overrides, $ip, $status, $calls, $lookups, $message]) {
    $fields = ['registration_form' => $overrides + $valid];
    if ($challenge !== null) {
        $fields[Turnstile::RESPONSE_FIELD] = $challenge;
    }

    $post = Request::create('https://register.example.com/ru/user/register', 'POST', $fields, server: ['REMOTE_ADDR' => $ip]);
    $post->setSession($session);
    $requests->push($post);
    $response = $turnstileController->register($post);
    $requests->pop();
    check($response->getStatusCode() === $status && str_contains($response->getContent(), $message), 'Turnstile registration returned an unexpected response.');
    check($siteverifyCalls === $calls && $repository->lookups === $lookups, 'Turnstile registration did not validate in the expected order.');
    check(!str_contains($response->getContent(), 'test-secret-key'), 'Turnstile registration exposed its secret key.');
}

foreach ([
    'success' => 'Регистрация успешна!',
    'fail' => 'Регистрация не удалась',
    'fail-mail' => 'Регистрация успешна, но мы не смогли отправить e-mail',
] as $outcome => $heading) {
    $result = $controller->result($outcome)->getContent();
    check(str_contains($result, $heading), 'Registration rendered an incorrect result.');
    check(str_contains($result, '<a href="/ru">Продолжить</a>') && substr_count($result, '<a href=') === 1, 'Registration result should link only to the configured success route.');
}

echo "Registration HTTP routes, forms, CSRF, rate limiting, Turnstile and rendering passed.\n";
