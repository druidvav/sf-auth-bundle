<?php

namespace Druidvav\AuthBundle\Tests;

use Druidvav\AuthBundle\Account\AccountService;
use DateTime;
use Druidvav\AuthBundle\Contract\DeletableUserInterface;
use Druidvav\AuthBundle\Contract\OAuthUserInterface;
use Druidvav\AuthBundle\Controller\AccountController;
use Druidvav\AuthBundle\Deletion\AccountDeletion;
use Druidvav\AuthBundle\Email\AuthMailer;
use Druidvav\AuthBundle\Entity\AbstractUserOAuth;
use Druidvav\AuthBundle\Form\AccountForm;
use Druidvav\AuthBundle\Form\PasswordChangeForm;
use Druidvav\AuthBundle\OAuth\OAuthProviders;
use Druidvav\AuthBundle\Recovery\SignedAccountLinkResponseListener;
use Druidvav\AuthBundle\Repository\UserOAuthRepository;
use ReflectionClass;
use ReflectionMethod;
use Symfony\Bridge\Twig\Extension\FormExtension;
use Symfony\Bridge\Twig\Extension\TranslationExtension;
use Symfony\Bridge\Twig\Form\TwigRendererEngine;
use Symfony\Component\DependencyInjection\Container;
use Symfony\Component\DependencyInjection\ServiceLocator;
use Symfony\Component\Form\Extension\Csrf\CsrfExtension;
use Symfony\Component\Form\Extension\HttpFoundation\HttpFoundationExtension;
use Symfony\Component\Form\Extension\Validator\ValidatorExtension;
use Symfony\Component\Form\FormRenderer;
use Symfony\Component\Form\Forms;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpFoundation\Session\Session;
use Symfony\Component\HttpFoundation\Session\Storage\MockArraySessionStorage;
use Symfony\Component\HttpKernel\Event\ResponseEvent;
use Symfony\Component\HttpKernel\Exception\AccessDeniedHttpException;
use Symfony\Component\HttpKernel\Exception\BadRequestHttpException;
use Symfony\Component\HttpKernel\Exception\NotFoundHttpException;
use Symfony\Component\HttpKernel\HttpKernelInterface;
use Symfony\Component\Routing\Exception\MethodNotAllowedException;
use Symfony\Component\Routing\Generator\UrlGenerator;
use Symfony\Component\Routing\Matcher\UrlMatcher;
use Symfony\Component\Routing\RequestContext;
use Symfony\Component\Routing\Route;
use Symfony\Component\Security\Core\Authentication\AuthenticationTrustResolver;
use Symfony\Component\Security\Core\Authentication\Token\RememberMeToken;
use Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorage;
use Symfony\Component\Security\Core\Authentication\Token\UsernamePasswordToken;
use Symfony\Component\Security\Core\Authorization\AccessDecisionManager;
use Symfony\Component\Security\Core\Authorization\AuthorizationChecker;
use Symfony\Component\Security\Core\Authorization\Voter\AuthenticatedVoter;
use Symfony\Component\Security\Core\Exception\AccessDeniedException;
use Symfony\Component\Security\Csrf\CsrfTokenManager;
use Symfony\Component\Security\Csrf\TokenStorage\SessionTokenStorage;
use Symfony\Component\Security\Http\Attribute\IsGranted;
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

$routes = loadAuthRoutes();
$routes->addPrefix('/{_locale}/user', requirements: ['_locale' => 'en|ru|hy']);
$routes->add('home', new Route('/{_locale}'));
$context = new RequestContext();
$context->setParameter('_locale', 'hy');
$generator = new UrlGenerator($routes, $context);
$matcher = new UrlMatcher($routes, $context);
$profilePath = '/hy/user/account';
$confirmPath = '/hy/user/account/confirm-email/15/test-token';
$confirmUrl = $generator->generate('user-account-confirm-email', [
    'id' => 15,
    'token' => 'test-token',
    'email' => 'new+address@example.com',
]);
$confirm = Request::create($confirmUrl);
check($confirm->getPathInfo() === $confirmPath && $confirm->query->get('email') === 'new+address@example.com', 'New email did not round-trip through the localized link.');

$kernel = new class implements HttpKernelInterface {
    public function handle(Request $request, int $type = self::MAIN_REQUEST, bool $catch = true): Response
    {
        throw new \LogicException('This fixture never handles requests.');
    }
};
$listener = new SignedAccountLinkResponseListener();
foreach (['GET', 'POST'] as $method) {
    $context->setMethod($method);
    check($matcher->match($profilePath)['_route'] === 'user-account', 'Account route did not match.');
    $attributes = $matcher->match($confirmPath);
    check($attributes['_route'] === 'user-account-confirm-email', 'Email confirmation route did not match.');
    $request = Request::create($confirmUrl, $method);
    $request->attributes->add($attributes);
    $response = new Response();
    $listener(new ResponseEvent($kernel, $request, HttpKernelInterface::MAIN_REQUEST, $response));
    check($response->headers->hasCacheControlDirective('no-store'), 'The email confirmation response is cacheable.');
    check($response->headers->get('Referrer-Policy') === 'no-referrer', 'The email confirmation response can send its URL in referrers.');
}
$context->setMethod('PUT');
expectException(MethodNotAllowedException::class, fn () => $matcher->match($confirmPath), 'Email confirmation matched PUT.');

$accountAction = new ReflectionMethod(AccountController::class, 'account');
check($accountAction->getAttributes(IsGranted::class)[0]->newInstance()->attribute === 'IS_AUTHENTICATED_REMEMBERED', 'Profile did not require authentication.');

$requests = new RequestStack();
$sessionRequest = new Request();
$sessionRequest->setSession(new Session(new MockArraySessionStorage()));
$requests->push($sessionRequest);
$csrf = new CsrfTokenManager(storage: new SessionTokenStorage($requests));
$forms = Forms::createFormFactoryBuilder()
    ->addExtension(new HttpFoundationExtension())
    ->addExtension(new ValidatorExtension(Validation::createValidator()))
    ->addExtension(new CsrfExtension($csrf))
    ->getFormFactory();

$user = new class extends TestUser implements DeletableUserInterface, OAuthUserInterface {
    private string $fullName = '';
    private ?DateTime $awaitsDeletionAt = null;

    public function getFullName(): string
    {
        return $this->fullName;
    }

    public function setFullName(string $fullName): self
    {
        $this->fullName = $fullName;

        return $this;
    }

    public function getAwaitsDeletionAt(): ?DateTime
    {
        return $this->awaitsDeletionAt;
    }

    public function setAwaitsDeletionAt(?DateTime $awaitsDeletionAt): self
    {
        $this->awaitsDeletionAt = $awaitsDeletionAt;

        return $this;
    }
};

foreach (['new@example.com' => true, 'invalid-address' => false] as $email => $valid) {
    $form = $forms->create(AccountForm::class, $user, ['csrf_token_id' => 'profile']);
    $form->get('email')->setData($user->getEmail());
    $form->handleRequest(Request::create($profilePath, 'POST', [
        $form->getName() => [
            'email' => $email,
            'fullName' => 'Updated name',
            'checkPassword' => 'entered-password',
            '_token' => $csrf->getToken('profile')->getValue(),
        ],
    ]));
    check($form->isSubmitted() && $form->isValid() === $valid, 'The account form did not validate the email as expected.');
    check($user->getEmail() === 'account@example.com' && $user->getPassword() === 'stored-password-hash', 'The account form mapped credentials.');
    check($user->getFullName() === 'Updated name', 'The account form did not map the profile name.');
}

$form = $forms->create(AccountForm::class, $user, ['has_password' => false]);
check(!$form->has('checkPassword'), 'A passwordless account was prompted for a current password.');
$form = $forms->create(PasswordChangeForm::class, $user, ['csrf_token_id' => 'profile-password']);
$form->handleRequest(Request::create($profilePath, 'POST', [
    $form->getName() => [
        'checkPassword' => 'entered-password',
        'newPassword' => ['first' => 'new-password', 'second' => 'new-password'],
        '_token' => $csrf->getToken('profile-password')->getValue(),
    ],
]));
check($form->isSubmitted() && $form->isValid() && $form->get('newPassword')->getData() === 'new-password', 'The password form lost the submitted new password.');
check($user->getPassword() === 'stored-password-hash', 'The password form mapped the new password.');

$translator = new Translator('hy');
$translator->addLoader('yaml', new YamlFileLoader());
$translator->addResource('yaml', dirname(__DIR__) . '/translations/auth.hy.yml', 'hy', 'auth');
$twigBridge = dirname(new ReflectionClass(FormExtension::class)->getFileName(), 2);
$filesystem = new FilesystemLoader([$twigBridge . '/Resources/views/Form']);
$filesystem->addPath(dirname(__DIR__) . '/templates', 'DvAuth');
$twig = new Environment(new ChainLoader([
    new ArrayLoader(['skeleton.twig' => '{% block body %}{% endblock %}']),
    $filesystem,
]), ['strict_variables' => true]);
$twig->addExtension(new FormExtension($translator));
$twig->addExtension(new TranslationExtension($translator));
$twig->addFunction(new TwigFunction('path', static function (string $route, array $parameters = []) use (&$generator): string {
    return $generator->generate($route, $parameters);
}));
$twig->addFunction(new TwigFunction('csrf_token', fn (string $id) => $csrf->getToken($id)->getValue()));
$twig->addRuntimeLoader(new FactoryRuntimeLoader([
    FormRenderer::class => fn () => new FormRenderer(new TwigRendererEngine(['form_div_layout.html.twig'], $twig), $csrf),
]));
$twig->addGlobal('app', ['user' => $user]);

$storage = new TokenStorage();
$storage->setToken(new UsernamePasswordToken($user, 'public', $user->getRoles()));
$authorization = new AuthorizationChecker($storage, new AccessDecisionManager([
    new AuthenticatedVoter(new AuthenticationTrustResolver()),
]));
$container = new Container();
$container->set('security.token_storage', $storage);
$container->set('router', $generator);
$container->set('security.authorization_checker', $authorization);
$container->set('form.factory', $forms);
$container->set('security.csrf.token_manager', $csrf);
$container->set('twig', $twig);

// Requests in this fixture must never invoke the service or the mailer.
$service = new ReflectionClass(AccountService::class)->newInstanceWithoutConstructor();
$mailer = new ReflectionClass(AuthMailer::class)->newInstanceWithoutConstructor();
$deletion = new AccountDeletion(false, null, $mailer);
$controller = new AccountController($service, $translator, new OAuthProviders(), $deletion, 'home');
$controller->setContainer($container);

$update = Request::create($profilePath, 'POST', [
    'account_form' => ['fullName' => 'Conflicting submission'],
    'password_change_form' => ['checkPassword' => 'entered-password'],
]);
expectException(BadRequestHttpException::class, fn () => $controller->account($update), 'The account accepted both profile forms in one request.');
check($user->getFullName() === 'Updated name', 'The rejected request changed the profile name.');

$invalidCsrf = Request::create($confirmUrl, 'POST', ['_token' => 'invalid']);
$storage->setToken(null);
expectException(AccessDeniedHttpException::class, fn () => $controller->confirmEmail($invalidCsrf, '15', 'test-token'), 'Public email confirmation accepted invalid CSRF.');
$storage->setToken(new UsernamePasswordToken($user, 'public', $user->getRoles()));

$profile = Request::create($profilePath);
$html = $controller->account($profile)->getContent();
check(str_contains($html, 'Հաշվի տվյալներ') && str_contains($html, 'Պահպանել'), 'Account profile did not render its translated title and submit button.');
check(str_contains($html, 'name="account_form[checkPassword]"'), 'Account profile omitted the current password for changing email.');
check(str_contains($html, 'name="password_change_form[newPassword][first]"'), 'Account profile omitted the password change form.');
check(!str_contains($html, 'Կապակցված հաշիվներ') && !str_contains($html, '/user/remove'), 'Disabled account features were rendered.');

$user->password = null;
$html = $controller->account($profile)->getContent();
check(str_contains($html, '/hy/user/confirm/resend') && str_contains($html, 'Սահմանել գաղտնաբառ'), 'A passwordless unconfirmed user could not request confirmation.');
check(!str_contains($html, 'checkPassword') && !str_contains($html, '/user/password-reset'), 'A passwordless unconfirmed user was shown password change controls.');
$user->emailConfirmed = true;
$html = $controller->account($profile)->getContent();
check(str_contains($html, '/hy/user/password-reset') && !str_contains($html, '/user/confirm/resend'), 'A passwordless confirmed user could not request a first password.');

$withoutEmailRoutes = loadAuthRoutes(emailEnabled: false);
$withoutEmailRoutes->addPrefix('/{_locale}/user');
$generator = new UrlGenerator($withoutEmailRoutes, $context);
$withoutEmail = new AccountController($service, $translator, new OAuthProviders(), $deletion, 'home', emailEnabled: false);
$withoutEmail->setContainer($container);

$user->emailConfirmed = false;
$user->password = 'stored-password-hash';
$html = $withoutEmail->account($profile)->getContent();
check(str_contains($html, 'name="account_form[fullName]"')
    && str_contains($html, 'name="password_change_form[newPassword][first]"'),
    'Profile and password forms were not available with mail disabled.',
);
check(!str_contains($html, 'name="account_form[email]"')
    && !str_contains($html, 'name="account_form[checkPassword]"')
    && !str_contains($html, '/user/confirm/resend'),
    'The profile showed email change or confirmation controls with mail disabled.',
);

$form = $forms->create(AccountForm::class, $user, ['email_enabled' => false, 'csrf_token_id' => 'profile']);
$form->handleRequest(Request::create($profilePath, 'POST', [
    $form->getName() => [
        'email' => 'forged@example.com',
        'fullName' => 'Updated name',
        '_token' => $csrf->getToken('profile')->getValue(),
    ],
]));
check($form->isSubmitted() && !$form->isValid() && $user->getEmail() === 'account@example.com',
    'The profile accepted an injected email form field with mail disabled.',
);

$user->password = null;
$storage->setToken(new RememberMeToken($user, 'public'));
$html = $withoutEmail->account($profile)->getContent();
$reauthentication = $generator->generate('user-login', ['_target_path' => $profilePath]);
check(str_contains($html, $reauthentication)
    && str_contains($html, $translator->trans('page_account.sign_in_to_manage_security', [], 'auth'))
    && !str_contains($html, '/user/password-reset'),
    'The remembered profile with email disabled did not offer reauthentication.',
);
expectException(NotFoundHttpException::class, fn () => $withoutEmail->confirmEmail($confirm, '15', 'test-token'), 'Email confirmation was available with mail disabled.');
$user->emailConfirmed = true;
$storage->setToken(new UsernamePasswordToken($user, 'public', $user->getRoles()));

$oauthRoutes = loadAuthRoutes(oauth: true);
$oauthRoutes->addPrefix('/{_locale}/user');
$generator = new UrlGenerator($oauthRoutes, $context);
$providers = new OAuthProviders(new ServiceLocator([
    'google' => static fn () => throw new \LogicException('The profile must not instantiate OAuth providers.'),
]));
$link = new class extends AbstractUserOAuth {
    private OAuthUserInterface $user;
    public int $identifier = 42;

    public function setUser(OAuthUserInterface $user): static
    {
        $this->user = $user;

        return $this;
    }

    public function getUser(): OAuthUserInterface
    {
        return $this->user;
    }

    public function getId(): ?int
    {
        return $this->identifier;
    }
};
$link->setUser($user)->setService('google')->setExternalName('Google profile');
$repository = new class extends UserOAuthRepository {
    public array $links = [];

    public function __construct() {}

    public function findLinks(OAuthUserInterface $user): array
    {
        return $this->links;
    }
};
$controller = new AccountController($service, $translator, $providers, $deletion, 'home', oauthRepository: $repository);
$controller->setContainer($container);

$html = $controller->account($profile)->getContent();
check(str_contains($html, 'list-group list-group-flush p-3') && substr_count($html, 'list-group-item auth-account-row') === 1, 'The enabled Google provider did not get its own list row.');
check(str_contains($html, 'fa-brands fa-google fs-5') && str_contains($html, 'Կապակցված չէ'), 'The unlinked Google row did not show its icon and status.');
check(str_contains($html, 'action="/hy/user/oauth/google/link" method="post"') && str_contains($html, 'aria-label="Միացնել Google"'), 'The enabled Google provider was not offered.');
check(!str_contains($html, 'Apple') && !str_contains($html, '/user/remove'), 'An unconfigured provider or deletion was rendered.');

$repository->links = [$link];
$html = $controller->account($profile)->getContent();
check(str_contains($html, 'Google profile') && !str_contains($html, 'Կապակցված չէ'), 'The existing OAuth link was not displayed.');
check(!str_contains($html, '/user/unlink/') && !str_contains($html, '/oauth/google/link'), 'A passwordless user could unlink or relink its only provider.');

$user->password = 'stored-password-hash';
$html = $controller->account($profile)->getContent();
check(str_contains($html, 'action="/hy/user/unlink/42" method="post"') && str_contains($html, 'btn btn-sm text-danger'), 'An account with a password could not unlink its only provider.');
check(str_contains($html, 'aria-label="Հեռացնել Google (Google profile)-ի կապը"'), 'The unlink action did not have an accessible label for the linked account.');

$providers = new OAuthProviders(new ServiceLocator([
    'google' => static fn () => throw new \LogicException('The profile must not instantiate OAuth providers.'),
    'apple' => static fn () => throw new \LogicException('The profile must not instantiate OAuth providers.'),
]));
$controller = new AccountController($service, $translator, $providers, $deletion, 'home', oauthRepository: $repository);
$controller->setContainer($container);
$googleEmailLink = clone $link;
$googleEmailLink->identifier = 43;
$googleEmailLink->setExternalName('')->setExternalEmail('google@example.com');
$appleLink = clone $link;
$appleLink->identifier = 44;
$appleLink->setService('apple')->setExternalName('');
$repository->links = [$appleLink, $link, $googleEmailLink];

$html = $controller->account($profile)->getContent();
check(substr_count($html, 'list-group-item auth-account-row') === 3 && substr_count($html, 'fa-brands fa-google fs-5') === 2, 'The profile did not retain multiple links to the same provider.');
check(strpos($html, 'fa-brands fa-google fs-5') < strpos($html, 'fa-brands fa-apple fs-5'), 'OAuth links were not displayed in configured provider order.');
check(str_contains($html, 'google@example.com') && str_contains($html, 'Կապակցված է'), 'OAuth links did not fall back to the email or connected status.');
check(str_contains($html, '/hy/user/unlink/43') && str_contains($html, '/hy/user/unlink/44'), 'Added OAuth rows did not have separate unlink actions.');

$repository->links = [$link];
$user->password = null;
$storage->setToken(new RememberMeToken($user, 'public'));
$html = $controller->account($profile)->getContent();
check(str_contains($html, $reauthentication) && str_contains($html, 'Կրկին մուտք գործեք'), 'A remembered passwordless user was not offered reauthentication.');

$user->password = 'stored-password-hash';
$html = $controller->account($profile)->getContent();
check(str_contains($html, 'name="account_form[fullName]"')
    && substr_count($html, $reauthentication) === 1,
    'A remembered session did not show profile editing and a single sign-in prompt.',
);
foreach (['account_form[email]', 'password_change_form', 'Google profile', '/user/unlink/', '/oauth/apple/link', '/user/password-reset', '/user/confirm/resend'] as $control) {
    check(!str_contains($html, $control), 'A remembered session showed an account security control.');
}
$forgedPassword = Request::create($profilePath, 'POST', ['password_change_form' => ['checkPassword' => 'fixture']]);
expectException(AccessDeniedException::class, fn () => $controller->account($forgedPassword), 'A remembered session could submit a password change.');
$forgedEmail = Request::create($profilePath, 'POST', [
    'account_form' => ['fullName' => $user->getFullName(), 'email' => 'forged@example.com', '_token' => $csrf->getToken('account_form')->getValue()],
]);
$response = $controller->account($forgedEmail);
check($response->getStatusCode() === Response::HTTP_UNPROCESSABLE_ENTITY && $user->getEmail() === 'account@example.com', 'A remembered session could inject an email through the profile form.');
$signedPost = Request::create($confirmUrl, 'POST', ['_token' => $csrf->getToken('user-account-confirm-email')->getValue()]);
foreach ([$confirm, $signedPost] as $request) {
    $response = $controller->confirmEmail($request, '15', 'test-token');
    check($response->getStatusCode() === Response::HTTP_SEE_OTHER && $response->getTargetUrl() === '/hy/user/login',
        'A remembered session did not redirect to login without carrying the signed URL.',
    );
}

$generator = new UrlGenerator($routes, $context);
$confirmationView = [
    'link_parameters' => ['id' => 15, 'token' => 'test-token', 'email' => 'new+address@example.com'],
    'success_route' => 'home',
];
$html = $twig->render('@DvAuth/account/confirm_email.html.twig', $confirmationView + ['can_confirm' => true, 'success' => false]);
check(str_contains($html, 'Հաստատեք ձեր նոր էլ. հասցեն') && str_contains($html, 'new+address@example.com'), 'The confirmation form did not show its translated heading and destination.');
check(str_contains($html, 'action="' . htmlspecialchars($confirmUrl) . '" method="post"') && str_contains($html, 'name="_token"'), 'The confirmation form lost its signed URL, POST method, or CSRF token.');

$html = $twig->render('@DvAuth/account/confirm_email.html.twig', $confirmationView + ['can_confirm' => false, 'success' => false]);
check(str_contains($html, 'Հղումն անվավեր է') && str_contains($html, 'href="/hy"') && !str_contains($html, 'test-token'), 'An invalid confirmation page did not hide its signed URL.');

echo "Account HTTP routes, signed link headers, form mapping, request guards and rendering passed.\n";
