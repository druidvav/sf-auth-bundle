<?php

namespace Druidvav\AuthBundle\Tests;

use Druidvav\AuthBundle\Contract\RegistrationUserInterface;
use Druidvav\AuthBundle\Controller\PasskeyController;
use Druidvav\AuthBundle\Controller\RegistrationController;
use Druidvav\AuthBundle\Form\RegistrationForm;
use Druidvav\AuthBundle\Passkey\PasskeyService;
use Druidvav\AuthBundle\Registration\RegistrationService;
use Druidvav\AuthBundle\Routing\AuthRouteLoader;
use Druidvav\AuthBundle\Security\BadgeAuthenticator;
use ReflectionClass;
use Symfony\Bundle\FrameworkBundle\Routing\AttributeRouteControllerLoader;
use Symfony\Component\Config\FileLocator;
use Symfony\Component\Config\Loader\LoaderResolver;
use Symfony\Component\DependencyInjection\Container;
use Symfony\Component\Form\AbstractTypeExtension;
use Symfony\Component\Form\Extension\Core\Type\CheckboxType;
use Symfony\Component\Form\Extension\Csrf\CsrfExtension;
use Symfony\Component\Form\Extension\Validator\ValidatorExtension;
use Symfony\Component\Form\FormBuilderInterface;
use Symfony\Component\Form\Forms;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\HttpFoundation\Session\Session;
use Symfony\Component\HttpFoundation\Session\Storage\MockArraySessionStorage;
use Symfony\Component\HttpKernel\Exception\BadRequestHttpException;
use Symfony\Component\HttpKernel\Exception\NotFoundHttpException;
use Symfony\Component\RateLimiter\RateLimiterFactory;
use Symfony\Component\RateLimiter\Storage\InMemoryStorage;
use Symfony\Component\Routing\Exception\ResourceNotFoundException;
use Symfony\Component\Routing\Loader\ContainerLoader;
use Symfony\Component\Routing\Loader\PhpFileLoader;
use Symfony\Component\Routing\Matcher\UrlMatcher;
use Symfony\Component\Routing\RequestContext;
use Symfony\Component\Security\Core\Authentication\AuthenticationTrustResolver;
use Symfony\Component\Security\Core\Authentication\Token\RememberMeToken;
use Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorage;
use Symfony\Component\Security\Core\Authentication\Token\SwitchUserToken;
use Symfony\Component\Security\Core\Authentication\Token\UsernamePasswordToken;
use Symfony\Component\Security\Core\Authorization\AccessDecisionManager;
use Symfony\Component\Security\Core\Authorization\AuthorizationChecker;
use Symfony\Component\Security\Core\Authorization\Voter\AuthenticatedVoter;
use Symfony\Component\Security\Core\Exception\AccessDeniedException;
use Symfony\Component\Security\Csrf\CsrfTokenManager;
use Symfony\Component\Security\Csrf\TokenStorage\SessionTokenStorage;
use Symfony\Component\Translation\Translator;
use Symfony\Component\Validator\Constraints\IsTrue;
use Symfony\Component\Validator\Validation;

require __DIR__ . '/bootstrap.php';

final class PasskeyRegistrationUser extends TestUser implements RegistrationUserInterface
{
    public ?int $id = null;
    public ?string $password = null;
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

foreach ([[false, false], [true, false], [false, true], [true, true]] as [$linking, $registration]) {
    $container = new Container();
    $container->set(AuthRouteLoader::class, new AuthRouteLoader(false, false, $linking, $registration));
    $loader = new PhpFileLoader(new FileLocator(dirname(__DIR__) . '/config'));
    new LoaderResolver([$loader, new ContainerLoader($container), new AttributeRouteControllerLoader()]);
    $routes = $loader->load('routes.php');

    foreach ([
        'dv_auth_passkey_login_options' => $linking || $registration,
        'dv_auth_passkey_login_complete' => $linking || $registration,
        'dv_auth_passkey_link_options' => $linking,
        'dv_auth_passkey_link_complete' => $linking,
        'dv_auth_passkey_remove' => $linking || $registration,
        'dv_auth_passkey_registration' => $registration,
        'dv_auth_passkey_registration_options' => $registration,
        'dv_auth_passkey_registration_complete' => $registration,
    ] as $route => $enabled) {
        $definition = $routes->get($route);
        check(($definition !== null) === $enabled, 'Passkey route did not respect its feature flags: ' . $route);
        if ($definition !== null && $route !== 'dv_auth_passkey_registration') {
            check($definition->getMethods() === ['POST'], 'Mutating passkey route accepted a non-POST method.');
        }
    }
    check($routes->get('dv_auth_passkey_rename') === null, 'The passkey rename route was registered.');
    $matcher = new UrlMatcher($routes, new RequestContext(method: 'POST'));
    expectException(ResourceNotFoundException::class, fn () => $matcher->match('/account/passkey/1/rename'), 'The passkey rename URL was reachable.');
    check($routes->get('user-register') !== null && $routes->get('user-login') !== null, 'Passkey flags hid password registration or login.');
}

$requests = new RequestStack();
$request = Request::create('/account/passkey/options', 'POST');
$request->setSession(new Session(new MockArraySessionStorage()));
$requests->push($request);
$csrf = new CsrfTokenManager(storage: new SessionTokenStorage($requests));
$forms = Forms::createFormFactoryBuilder()
    ->addExtension(new ValidatorExtension(Validation::createValidator()))
    ->addExtension(new CsrfExtension($csrf))
    ->addTypeExtension(new class extends AbstractTypeExtension {
        public static function getExtendedTypes(): iterable
        {
            return [RegistrationForm::class];
        }

        public function buildForm(FormBuilderInterface $builder, array $options): void
        {
            $builder->add('consent', CheckboxType::class, ['mapped' => false, 'constraints' => [new IsTrue()]]);
        }
    })
    ->getFormFactory();

$options = ['passkey_registration' => true, 'csrf_token_id' => 'dv_auth_passkey_registration'];
$submission = [
    'email' => 'account@example.com',
    'fullName' => 'Example Person',
    'consent' => '1',
    '_token' => $csrf->getToken('dv_auth_passkey_registration')->getValue(),
];
foreach ([
    [[], true],
    [['fullName' => ''], false],
    [['email' => ''], false],
    [['consent' => null], false],
    [['_token' => 'invalid'], false],
    [['newPassword' => ['first' => 'password', 'second' => 'password']], false],
] as [$changes, $expected]) {
    $user = new PasskeyRegistrationUser();
    $form = $forms->create(RegistrationForm::class, $user, $options);
    check(!$form->has('newPassword') && $form->has('consent'), 'Passkey form did not preserve registration extensions.');
    $form->submit($changes + $submission);
    check($form->isValid() === $expected, 'Passkey form did not validate fields, extensions and CSRF.');
    check($user->getPassword() === null, 'Passkey registration set a password.');
}

$passwordForm = $forms->create(RegistrationForm::class, new PasskeyRegistrationUser());
check($passwordForm->has('newPassword') && $passwordForm->has('consent'), 'The original registration form changed.');

$passkeys = (new ReflectionClass(PasskeyService::class))->newInstanceWithoutConstructor();
$service = (new ReflectionClass(RegistrationService::class))->newInstanceWithoutConstructor();
$limiter = new RateLimiterFactory(['id' => 'passkey-web', 'policy' => 'fixed_window', 'limit' => 2, 'interval' => '1 minute'], new InMemoryStorage());
$translator = new Translator('en');
$registrationController = new RegistrationController($service, $limiter, $translator, PasskeyRegistrationUser::class, 'home', passkeys: $passkeys);
expectException(NotFoundHttpException::class, fn () => $registrationController->passkeyRegistration(), 'Disabled passkey registration page was accessible.');
expectException(NotFoundHttpException::class, fn () => $registrationController->passkeyOptions($request), 'Disabled signup challenge was accessible.');
expectException(NotFoundHttpException::class, fn () => $registrationController->passkeyComplete($request), 'Disabled signup verification was accessible.');

$storage = new TokenStorage();
$authorization = new AuthorizationChecker($storage, new AccessDecisionManager([
    new AuthenticatedVoter(new AuthenticationTrustResolver()),
]));
$container = new Container();
$container->set('security.token_storage', $storage);
$container->set('security.authorization_checker', $authorization);
$container->set('security.csrf.token_manager', $csrf);
$linkingController = new PasskeyController($passkeys, $limiter, $translator, 'user-account', true);
$linkingController->setContainer($container);
$signupOnlyController = new PasskeyController($passkeys, $limiter, $translator, 'user-account', false);
$signupOnlyController->setContainer($container);

$user = new TestUser();
$token = new UsernamePasswordToken($user, 'main', $user->getRoles());
expectException(NotFoundHttpException::class, fn () => $signupOnlyController->linkOptions($request), 'Signup-only mode accepted a link challenge.');
expectException(NotFoundHttpException::class, fn () => $signupOnlyController->linkComplete($request), 'Signup-only mode accepted link verification.');

$operations = [
    [fn () => $linkingController->linkOptions($request), 'dv_auth_passkey_link'],
    [fn () => $linkingController->linkComplete($request), 'dv_auth_passkey_link'],
    [fn () => $linkingController->remove($request, 1), 'dv_auth_passkey_remove_1'],
];
foreach ($operations as [$action, $csrfId]) {
    $request->request->set('_token', $csrf->getToken($csrfId)->getValue());
    $storage->setToken(new RememberMeToken($user, 'main'));
    expectException(AccessDeniedException::class, $action, 'Remember-me authentication could manage passkeys.');
    $storage->setToken(new SwitchUserToken($user, 'main', $user->getRoles(), $token));
    expectException(AccessDeniedException::class, $action, 'Impersonated authentication could manage passkeys.');

    $badgeToken = new RememberMeToken($user, 'main');
    $badgeToken->setAttribute(BadgeAuthenticator::TOKEN_HASH, hash('sha256', 'fixture'));
    $storage->setToken($badgeToken);
    expectException(AccessDeniedException::class, $action, 'Badge authentication could manage passkeys.');

    $storage->setToken($token);
    $request->request->remove('_token');
    expectException(AccessDeniedException::class, static function () use ($action): void {
        try {
            $action();
        } catch (AccessDeniedException $exception) {
            check($exception->getMessage() === 'Invalid CSRF token.', 'Full authentication did not reach CSRF validation.');

            throw $exception;
        }
    }, 'Passkey management accepted a missing CSRF token.');
}

$request->request->set('_token', $csrf->getToken('dv_auth_passkey_link')->getValue());
expectException(BadRequestHttpException::class, fn () => $linkingController->linkComplete($request), 'Full authentication did not reach credential payload validation.');

echo "Passkey route flags, signup form extensions and profile authorization passed.\n";
