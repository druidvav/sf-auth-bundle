<?php

namespace Druidvav\AuthBundle\Tests;

use Druidvav\AuthBundle\Account\AccountService;
use Druidvav\AuthBundle\Command\DeleteDueAccountsCommand;
use Druidvav\AuthBundle\Controller\AccountController;
use Druidvav\AuthBundle\Controller\AccountDeletionController;
use Druidvav\AuthBundle\Controller\BadgeController;
use Druidvav\AuthBundle\Controller\LoginController;
use Druidvav\AuthBundle\Controller\OAuthController;
use Druidvav\AuthBundle\Controller\PasskeyController;
use Druidvav\AuthBundle\Controller\RecoveryController;
use Druidvav\AuthBundle\Controller\RegistrationController;
use Druidvav\AuthBundle\Deletion\AccountDeletion;
use Druidvav\AuthBundle\DvAuthBundle;
use Druidvav\AuthBundle\Email\AccountEmailFactory;
use Druidvav\AuthBundle\Email\AccountLinkSigner;
use Druidvav\AuthBundle\Email\AuthMailer;
use Druidvav\AuthBundle\Email\EmailContext;
use Druidvav\AuthBundle\Form\AccountForm;
use Druidvav\AuthBundle\Form\PasswordChangeForm;
use Druidvav\AuthBundle\Form\RegistrationForm;
use Druidvav\AuthBundle\OAuth\OAuthAccountResolver;
use Druidvav\AuthBundle\OAuth\OAuthBrowserState;
use Druidvav\AuthBundle\OAuth\OAuthLogin;
use Druidvav\AuthBundle\OAuth\OAuthProviders;
use Druidvav\AuthBundle\OAuth\OAuthStateStore;
use Druidvav\AuthBundle\OAuth\UserOAuthService;
use Druidvav\AuthBundle\Passkey\PasskeyChallengeStore;
use Druidvav\AuthBundle\Passkey\PasskeyConfiguration;
use Druidvav\AuthBundle\Passkey\PasskeyService;
use Druidvav\AuthBundle\Recovery\AccountRecovery;
use Druidvav\AuthBundle\Recovery\RecoveryLimiter;
use Druidvav\AuthBundle\Recovery\SignedAccountLinkResponseListener;
use Druidvav\AuthBundle\Registration\RegistrationService;
use Druidvav\AuthBundle\Registration\Turnstile;
use Druidvav\AuthBundle\Repository\UserOAuthRepository;
use Druidvav\AuthBundle\Repository\UserPasskeyRepository;
use Druidvav\AuthBundle\Routing\AuthRouteLoader;
use Druidvav\AuthBundle\Security\BadgeAuthenticator;
use Druidvav\AuthBundle\Security\LoginSuccessHandler;
use Druidvav\AuthBundle\Security\LoginTarget;
use Druidvav\AuthBundle\Security\PasskeyAuthenticator;
use Druidvav\AuthBundle\Security\ProgrammaticLogin;
use Druidvav\AuthBundle\Security\UserChecker;
use Druidvav\AuthBundle\Security\UserProvider;
use Druidvav\DvEmailBundle\DvEmailBundle;
use Symfony\Bundle\FrameworkBundle\DependencyInjection\FrameworkExtension;
use Symfony\Bundle\SecurityBundle\DependencyInjection\SecurityExtension;
use Symfony\Bundle\SecurityBundle\DependencyInjection\Security\Factory\CustomAuthenticatorFactory;
use Symfony\Bundle\SecurityBundle\DependencyInjection\Security\Factory\FormLoginFactory;
use Symfony\Bundle\SecurityBundle\DependencyInjection\Security\Factory\RememberMeFactory;
use Symfony\Component\Config\Definition\Exception\InvalidConfigurationException;
use Symfony\Component\Config\Definition\Processor;
use Symfony\Component\DependencyInjection\ChildDefinition;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Reference;
use Symfony\Component\HttpClient\HttpClient;
use Symfony\Component\HttpKernel\KernelEvents;
use Symfony\Component\Lock\LockFactory;
use Symfony\Component\Lock\Store\MemcachedStore;
use Symfony\Component\RateLimiter\RateLimiterFactory;
use Symfony\Component\RateLimiter\Storage\CacheStorage;
use Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorage;
use Symfony\Component\Security\Http\Session\SessionAuthenticationStrategyInterface;

require __DIR__ . '/bootstrap.php';

function loadConfig(array $config = [], bool $emailBundleRegistered = true): ContainerBuilder
{
    $container = new ContainerBuilder();
    $container->setParameter('kernel.environment', 'test');
    $container->setParameter('kernel.build_dir', sys_get_temp_dir());
    $container->setParameter('kernel.bundles', $emailBundleRegistered ? ['DvEmailBundle' => DvEmailBundle::class] : []);
    (new DvAuthBundle())->getContainerExtension()->load([$config], $container);

    return $container;
}

function checkReference(mixed $argument, string $id): void
{
    check($argument instanceof Reference && (string) $argument === $id, sprintf('Expected reference to "%s".', $id));
}

function loadSecurityConfig(array $authConfig, array ...$securityConfigs): array
{
    $container = new ContainerBuilder();
    $container->setParameter('kernel.environment', 'test');
    $container->setParameter('kernel.build_dir', sys_get_temp_dir());
    $container->setParameter('app.login_firewall', 'main');
    $authExtension = (new DvAuthBundle())->getContainerExtension();
    $securityExtension = new SecurityExtension();
    $securityExtension->addAuthenticatorFactory(new FormLoginFactory());
    $securityExtension->addAuthenticatorFactory(new CustomAuthenticatorFactory());
    $securityExtension->addAuthenticatorFactory(new RememberMeFactory());
    $container->registerExtension($authExtension);
    $container->registerExtension($securityExtension);
    $container->loadFromExtension('dv_auth', $authConfig);
    foreach ($securityConfigs as $config) {
        $container->loadFromExtension('security', $config);
    }
    $authExtension->prepend($container);

    $configs = $container->getParameterBag()->resolveValue($container->getExtensionConfig('security'));
    return (new Processor())->processConfiguration($securityExtension->getConfiguration($configs, $container), $configs);
}

$default = loadConfig(emailBundleRegistered: false);
check(!$default->hasDefinition(UserProvider::class), 'User provider was registered without user configuration.');
check(!$default->hasDefinition(ProgrammaticLogin::class), 'Programmatic login was registered without a firewall.');
check(!$default->hasDefinition(DeleteDueAccountsCommand::class), 'Cleanup command was registered while account deletion is disabled.');
check($default->getParameter('dv_auth.account_deletion') === false, 'Account deletion is enabled by default.');
$deletion = $default->getDefinition(AccountDeletion::class);
check($deletion->getArgument(0) === false, 'Disabled account deletion service received the wrong flag.');
check($deletion->getArgument(1) === null, 'Disabled account deletion service received a repository.');
check($deletion->getArgument(2) === null, 'Disabled email still wired a deletion mailer.');
check(!$default->hasDefinition(EmailContext::class), 'Email context was registered without email configuration.');
check(!$default->hasDefinition(AccountEmailFactory::class), 'Email factory was registered without DvEmailBundle.');
check(!$default->hasDefinition(AuthMailer::class), 'Mailer was registered without DvEmailBundle.');
check(!$default->hasDefinition(AccountLinkSigner::class), 'Account link signer was registered without DvEmailBundle.');
check(loadConfig()->getDefinition(AccountEmailFactory::class)->getArgument('$emailContext') === null, 'Email factory received a context without email configuration.');

check(!$default->hasDefinition(OAuthStateStore::class), 'OAuth state was registered without OAuth configuration.');
check(!$default->hasDefinition(OAuthBrowserState::class), 'OAuth browser state was registered without OAuth configuration.');
check(!$default->hasDefinition(OAuthAccountResolver::class), 'OAuth account resolver was registered without OAuth configuration.');
check(!$default->hasDefinition(OAuthController::class), 'OAuth controller was registered without OAuth configuration.');
check(!$default->hasDefinition(UserOAuthRepository::class), 'OAuth repository was registered without OAuth configuration.');
check(!$default->hasDefinition(UserOAuthService::class), 'OAuth account service was registered without OAuth configuration.');

check(!$default->hasDefinition(AccountRecovery::class), 'Recovery service was registered without recovery configuration.');
check(!$default->hasDefinition(RecoveryController::class), 'Recovery controller was registered without recovery configuration.');
check(!$default->hasDefinition(RegistrationService::class), 'Registration service was registered without web configuration.');
check(!$default->hasDefinition(RegistrationController::class), 'Registration controller was registered without web configuration.');
check(!$default->hasDefinition(RecoveryLimiter::class), 'Recovery limiter was registered without recovery configuration.');

check(!$default->hasDefinition(SignedAccountLinkResponseListener::class), 'Signed link listener was registered without recovery configuration.');

check(!$default->hasDefinition(AuthRouteLoader::class), 'Auth route loader was registered without web configuration.');
check(!$default->hasDefinition(LoginController::class), 'Login controller was registered without web configuration.');
check(!$default->hasDefinition(LoginSuccessHandler::class), 'Login success handler was registered without web configuration.');

$emailConfig = [
    'project_name' => 'Example',
    'project_domain' => 'example.com',
    'support_email' => 'support@example.com',
];
$email = loadConfig(['email' => $emailConfig]);
check($email->getDefinition(EmailContext::class)->getArguments() === array_values($emailConfig), 'Email context configuration was ignored.');
checkReference($email->getDefinition(AccountEmailFactory::class)->getArgument('$emailContext'), EmailContext::class);

foreach (array_keys($emailConfig) as $field) {
    $incomplete = $emailConfig;
    unset($incomplete[$field]);
    expectException(InvalidConfigurationException::class, fn () => loadConfig(['email' => $incomplete]), 'Incomplete email configuration was accepted.');
    expectException(InvalidConfigurationException::class, fn () => loadConfig(['email' => array_replace($emailConfig, [$field => ''])]), 'Empty email field was accepted.');
}

$providerConfig = [
    'user_class' => TestUser::class,
    'user_repository' => 'app.user_repository',
];
$webConfig = $providerConfig + [
    'firewall' => 'main',
    'success_route' => 'homepage',
    'memcached_service' => 'app.memcached',
    'email' => $emailConfig,
];
$recovery = loadConfig($webConfig);
$webWithoutEmail = array_diff_key($webConfig, ['email' => true]);
expectException(InvalidConfigurationException::class, fn () => loadConfig($webConfig, emailBundleRegistered: false), 'Email configuration was accepted without DvEmailBundle.');
$mailLess = loadConfig($webWithoutEmail + ['account_deletion' => true], emailBundleRegistered: false);
foreach ([
    EmailContext::class,
    AccountEmailFactory::class,
    AuthMailer::class,
    AccountLinkSigner::class,
    AccountRecovery::class,
    RecoveryController::class,
    RecoveryLimiter::class,
    SignedAccountLinkResponseListener::class,
    RegistrationService::class,
    RegistrationController::class,
    RegistrationForm::class,
    'dv_auth.recovery.cache',
    'dv_auth.recovery.reset_ip',
    'dv_auth.recovery.reset_email',
    'dv_auth.recovery.resend',
    'dv_auth.registration.limiter',
    'dv_auth.limiter_storage',
] as $id) {
    check(!$mailLess->hasDefinition($id), 'Authentication without DvEmailBundle registered a mail service: ' . $id);
}
foreach ([AccountController::class, AccountDeletionController::class, LoginController::class, ProgrammaticLogin::class] as $id) {
    check($mailLess->hasDefinition($id), 'Authentication without DvEmailBundle omitted an account service: ' . $id);
}
check($mailLess->getDefinition(AuthRouteLoader::class)->getArguments() === [false, true, false, false, false, false], 'Auth route loader ignored the absence of DvEmailBundle.');
check($mailLess->getDefinition(AccountService::class)->getArgument('$mailer') === null, 'Authentication without DvEmailBundle wired the account mailer.');
check($mailLess->getDefinition(AccountService::class)->getArgument('$signer') === null, 'Authentication without DvEmailBundle wired the account link signer.');
check($mailLess->getDefinition(AccountDeletion::class)->getArgument(2) === null, 'Authentication without DvEmailBundle wired the deletion mailer.');
check($mailLess->getDefinition(AccountController::class)->getArgument('$emailEnabled') === false, 'Authentication without DvEmailBundle exposed email controls.');
check($mailLess->getDefinition(LoginController::class)->getArgument('$emailEnabled') === false, 'Authentication without DvEmailBundle exposed recovery on login.');
check($mailLess->getDefinition(LoginController::class)->getArgument('$registrationEnabled') === false, 'Authentication without DvEmailBundle exposed self-registration on login.');
$mailLessRoutes = loadAuthRoutes(oauth: true, accountDeletion: true, passkeyLinking: true, emailEnabled: false);
foreach (['user-password-reset', 'user-password-set', 'user-confirm', 'user-confirm-resend', 'user-account-confirm-email', 'user-register', 'user-register-result', 'dv_auth_passkey_registration'] as $name) {
    check($mailLessRoutes->get($name) === null, 'Authentication without DvEmailBundle exposed a mail route: ' . $name);
}
foreach (['user-login', 'user-account', 'user-remove', 'user-oauth-connect', 'dv_auth_passkey_login_options', 'dv_auth_passkey_link_options'] as $name) {
    check($mailLessRoutes->get($name) !== null, 'Authentication without DvEmailBundle omitted an account route: ' . $name);
}
$routeLoader = $recovery->getDefinition(AuthRouteLoader::class);
check($routeLoader->hasTag('routing.route_loader'), 'Auth route loader is not available to Symfony service routing.');
check($routeLoader->getArguments() === [false, false, false, false, true, true], 'Auth route loader received incorrect defaults for password login.');
check(!$recovery->hasDefinition(AccountDeletionController::class), 'Account deletion controller was registered while disabled.');
check(!$recovery->hasDefinition(OAuthController::class), 'OAuth controller was registered without OAuth configuration.');
check(!$default->hasDefinition(AccountController::class), 'The account controller requires web configuration.');
$account = $recovery->getDefinition(AccountController::class);
check($account->hasTag('controller.service_arguments') && $account->hasTag('container.service_subscriber'), 'Account controller tags are missing.');
check($account->getArgument('$accountRoute') === 'user-account', 'Account route default was ignored.');
check($account->getArgument('$oauthRepository') === null, 'Profile requires OAuth when it is disabled.');
checkReference($recovery->getDefinition(AccountService::class)->getArgument('$repository'), 'app.user_repository');
foreach ([AccountForm::class, PasswordChangeForm::class] as $type) {
    check($recovery->getDefinition($type)->hasTag('form.type'), 'Profile form type is missing.');
}
$loginController = $recovery->getDefinition(LoginController::class);
check($loginController->isAutowired() && $loginController->hasTag('controller.service_arguments') && $loginController->hasTag('container.service_subscriber'), 'Login controller service tags are incomplete.');
check($loginController->getArgument('$successRoute') === 'homepage', 'Login success route was ignored.');
check($loginController->getArgument('$registrationEnabled') === true, 'Self-registration should be enabled by default.');
check($recovery->getDefinition(OAuthProviders::class)->getArgument('$locator') === null, 'Password login received an OAuth service locator without OAuth configuration.');
check($recovery->getDefinition(LoginTarget::class)->getArgument('$firewallName') === 'main', 'Login target firewall was ignored.');
check($recovery->getDefinition(LoginSuccessHandler::class)->getArgument('$defaultSuccessRoute') === 'homepage', 'Login handler default success route was ignored.');
$recoveryPool = $recovery->getDefinition('dv_auth.recovery.cache');
check($recoveryPool instanceof ChildDefinition && $recoveryPool->getParent() === 'cache.adapter.memcached', 'Recovery cache does not use the Memcached adapter.');
check($recoveryPool->getTag('cache.pool') === [['provider' => 'app.memcached']], 'Recovery cache pool uses the wrong provider.');
$sharedLocks = $recovery->getDefinition('dv_auth.lock_store');
check($sharedLocks->getClass() === MemcachedStore::class, 'Authentication locks do not use the Memcached store.');
checkReference($sharedLocks->getArgument(0), 'app.memcached');
$lockFactory = $recovery->getDefinition('dv_auth.lock_factory');
check($lockFactory->getClass() === LockFactory::class, 'Authentication lock factory definition is invalid.');
checkReference($lockFactory->getArgument(0), 'dv_auth.lock_store');
$storage = $recovery->getDefinition('dv_auth.limiter_storage');
check($storage->getClass() === CacheStorage::class, 'Recovery limiter state does not use Symfony cache.');
checkReference($storage->getArgument(0), 'dv_auth.recovery.cache');
$recoveryLimiter = $recovery->getDefinition(RecoveryLimiter::class);
foreach ([
    'reset_ip' => [0, 2, '600 seconds'],
    'reset_email' => [1, 2, '600 seconds'],
    'resend' => [2, 6, '86400 seconds'],
] as $name => [$argument, $limit, $interval]) {
    $id = 'dv_auth.recovery.' . $name;
    checkReference($recoveryLimiter->getArgument($argument), $id);
    $definition = $recovery->getDefinition($id);
    check($definition->getClass() === RateLimiterFactory::class, 'A recovery rate limiter does not use the Symfony factory.');
    check($definition->getArgument(0) === [
        'id' => $id,
        'policy' => 'fixed_window',
        'limit' => $limit,
        'interval' => $interval,
    ], 'A recovery rate limiter has incorrect defaults.');
    checkReference($definition->getArgument(1), 'dv_auth.limiter_storage');
    checkReference($definition->getArgument(2), 'dv_auth.lock_factory');
}
$accountRecovery = $recovery->getDefinition(AccountRecovery::class);
check($accountRecovery->isAutowired(), 'Recovery service is not autowired.');
checkReference($accountRecovery->getArgument('$repository'), 'app.user_repository');
$signedLinkListener = $recovery->getDefinition(SignedAccountLinkResponseListener::class);
check($signedLinkListener->getTag('kernel.event_listener') === [['event' => KernelEvents::RESPONSE]], 'Signed link listener was not wired to the response event.');
$recoveryController = $recovery->getDefinition(RecoveryController::class);
check($recoveryController->isAutowired() && $recoveryController->hasTag('controller.service_arguments') && $recoveryController->hasTag('container.service_subscriber'), 'Recovery controller service tags are incomplete.');
check($recoveryController->getArgument('$successRoute') === 'homepage', 'Recovery success route was ignored.');
check($recoveryController->getArgument('$accountRoute') === 'user-account', 'Recovery default account route was ignored.');

$registrationController = $recovery->getDefinition(RegistrationController::class);
check($registrationController->isAutowired() && $registrationController->hasTag('controller.service_arguments') && $registrationController->hasTag('container.service_subscriber'), 'Registration controller service tags are incomplete.');
check($registrationController->getArgument('$userClass') === TestUser::class && $registrationController->getArgument('$successRoute') === 'homepage', 'Registration controller did not receive the user class or success route.');
checkReference($registrationController->getArgument('$registrationLimiter'), 'dv_auth.registration.limiter');
check($recovery->getDefinition(RegistrationForm::class)->hasTag('form.type'), 'Registration form is not registered with Symfony Form.');
checkReference($recovery->getDefinition(RegistrationService::class)->getArgument('$repository'), 'app.user_repository');
$registrationLimiter = $recovery->getDefinition('dv_auth.registration.limiter');
check($registrationLimiter->getClass() === RateLimiterFactory::class, 'Registration does not use the Symfony rate limiter.');
check($registrationLimiter->getArgument(0) === [
    'id' => 'dv_auth.registration',
    'policy' => 'fixed_window',
    'limit' => 5,
    'interval' => '3600 seconds',
], 'Registration rate limiter has incorrect defaults.');
checkReference($registrationLimiter->getArgument(1), 'dv_auth.limiter_storage');
checkReference($registrationLimiter->getArgument(2), 'dv_auth.lock_factory');
check(!$recovery->hasDefinition(Turnstile::class), 'Turnstile was registered without configuration.');
check($registrationController->getArgument('$turnstile') === null, 'Turnstile was injected without configuration.');

$turnstileKeys = ['site_key' => 'test-site-key', 'secret_key' => 'test-secret-key'];
$turnstileConfig = $webConfig + ['turnstile' => $turnstileKeys];
$withTurnstile = loadConfig($turnstileConfig);
checkReference($withTurnstile->getDefinition(RegistrationController::class)->getArgument('$turnstile'), Turnstile::class);
$turnstileDefinition = $withTurnstile->getDefinition(Turnstile::class);
checkReference($turnstileDefinition->getArgument(0), 'dv_auth.turnstile.http_client');
check(array_slice($turnstileDefinition->getArguments(), 1) === array_values($turnstileKeys), 'Turnstile did not receive both keys.');
check($withTurnstile->getDefinition('dv_auth.turnstile.http_client')->getFactory() === [HttpClient::class, 'create'], 'Turnstile did not receive a dedicated HTTP transport.');
check(!loadConfig($turnstileConfig + ['registration' => ['enabled' => false]])->hasDefinition(Turnstile::class), 'Turnstile was registered with self-registration disabled.');
check(!loadConfig($webWithoutEmail + ['turnstile' => $turnstileKeys], emailBundleRegistered: false)->hasDefinition(Turnstile::class), 'Turnstile was registered without email registration.');
foreach (array_keys($turnstileKeys) as $key) {
    expectException(InvalidConfigurationException::class, fn () => loadConfig($webConfig + [
        'turnstile' => array_diff_key($turnstileKeys, [$key => true]),
    ]), 'An incomplete Turnstile configuration was accepted.');
    expectException(InvalidConfigurationException::class, fn () => loadConfig($webConfig + [
        'turnstile' => array_replace($turnstileKeys, [$key => ' ']),
    ]), 'An empty Turnstile key was accepted.');
}

$csrfContainer = new ContainerBuilder();
$csrfContainer->setParameter('kernel.environment', 'test');
$csrfContainer->setParameter('kernel.build_dir', sys_get_temp_dir());
$csrfContainer->setParameter('kernel.bundles', ['DvEmailBundle' => DvEmailBundle::class]);
$csrfContainer->registerExtension(new FrameworkExtension());
$extension = (new DvAuthBundle())->getContainerExtension();
$csrfContainer->registerExtension($extension);
$csrfContainer->loadFromExtension('dv_auth', $webConfig);
$extension->prepend($csrfContainer);
check($csrfContainer->getExtensionConfig('framework')[0]['csrf_protection']['stateless_token_ids'] === ['user-confirm-resend'], 'Confirmation resend CSRF must be stateless without explicit recovery configuration.');

$securityConfig = ['firewalls' => [
    'dev' => ['security' => false, 'pattern' => '^/assets/'],
    'other' => ['pattern' => '^/other/', 'user_checker' => 'app.other_checker'],
    'main' => ['lazy' => true],
]];
$firewalls = loadSecurityConfig(array_replace($webConfig, ['firewall' => '%app.login_firewall%']), $securityConfig)['firewalls'];
check(array_keys($firewalls) === ['dev', 'other', 'main'], 'Web configuration changed firewall order.');
check(!$firewalls['dev']['security'] && $firewalls['dev']['pattern'] === '^/assets/', 'Web configuration changed the dev firewall.');
check($firewalls['other']['user_checker'] === 'app.other_checker' && !isset($firewalls['other']['form_login']) && !isset($firewalls['other']['logout']), 'Web configuration changed an unselected firewall.');
check($firewalls['main']['lazy'] && $firewalls['main']['user_checker'] === UserChecker::class, 'Web firewall did not retain its settings or receive the bundled user checker.');
check($firewalls['main']['form_login']['login_path'] === 'user-login', 'Web firewall did not receive the login path.');
check($firewalls['main']['form_login']['check_path'] === 'user-login-check', 'Web firewall did not receive the login check path.');
check($firewalls['main']['form_login']['enable_csrf'], 'Web firewall did not enable login CSRF.');
check($firewalls['main']['form_login']['success_handler'] === LoginSuccessHandler::class, 'Web firewall did not receive the login success handler.');
check($firewalls['main']['logout']['path'] === 'user-logout' && $firewalls['main']['logout']['target'] === 'user-login', 'Web firewall did not receive logout routes.');
check(!isset($firewalls['main']['remember_me']), 'Web configuration enabled remember-me without a firewall setting.');

$rememberMeConfig = ['firewalls' => ['main' => ['remember_me' => [
    'name' => 'ACCOUNT_REMEMBERME',
    'signature_properties' => ['password', 'email'],
]]]];
$rememberMe = loadSecurityConfig($webConfig, $securityConfig, $rememberMeConfig)['firewalls']['main']['remember_me'];
foreach ([
    'name' => 'ACCOUNT_REMEMBERME',
    'signature_properties' => ['password', 'email'],
    'secret' => '%kernel.secret%',
    'lifetime' => 31536000,
    'path' => '/',
    'domain' => null,
] as $option => $value) {
    check(array_key_exists($option, $rememberMe) && $rememberMe[$option] === $value, sprintf('Unexpected remember-me value for "%s".', $option));
}

$rememberMeOverrides = [
    'secret' => 'custom-remember-me-secret',
    'lifetime' => 3600,
    'path' => '/account',
    'domain' => 'example.com',
];
$rememberMe = loadSecurityConfig($webConfig, $securityConfig, $rememberMeConfig, [
    'firewalls' => ['main' => ['remember_me' => $rememberMeOverrides]],
])['firewalls']['main']['remember_me'];
foreach ($rememberMeOverrides as $option => $value) {
    check($rememberMe[$option] === $value, sprintf('Explicit remember-me value for "%s" was overwritten.', $option));
}

$firewalls = loadSecurityConfig($webConfig, $securityConfig, $rememberMeConfig, [
    'firewalls' => ['main' => ['remember_me' => false]],
])['firewalls'];
check(!isset($firewalls['main']['remember_me']), 'Web configuration enabled explicitly disabled remember-me.');

$firewalls = loadSecurityConfig($webConfig, $securityConfig, ['firewalls' => ['main' => [
    'user_checker' => 'app.user_checker',
    'form_login' => ['success_handler' => 'app.login_success', 'enable_csrf' => false],
    'logout' => ['target' => 'app_logged_out'],
]]])['firewalls'];
check($firewalls['main']['user_checker'] === 'app.user_checker', 'Explicit user checker was overwritten.');
check($firewalls['main']['form_login']['success_handler'] === 'app.login_success' && !$firewalls['main']['form_login']['enable_csrf'], 'Explicit login settings were overwritten.');
check($firewalls['main']['form_login']['check_path'] === 'user-login-check' && $firewalls['main']['logout']['path'] === 'user-logout', 'A partial override suppressed other web defaults.');
check($firewalls['main']['logout']['target'] === 'app_logged_out', 'Explicit logout target was overwritten.');

$firewalls = loadSecurityConfig($webConfig, $securityConfig, ['firewalls' => ['main' => ['form_login' => false, 'logout' => false]]])['firewalls'];
check(!isset($firewalls['main']['form_login']) && !isset($firewalls['main']['logout']), 'Explicitly disabled authenticators were enabled.');
$firewalls = loadSecurityConfig(['firewall' => 'main'], $securityConfig)['firewalls'];
check($firewalls['main']['user_checker'] === 'security.user_checker' && !isset($firewalls['main']['form_login']) && !isset($firewalls['main']['logout']), 'Programmatic login configuration altered the web firewall.');
expectException(InvalidConfigurationException::class, fn () => loadSecurityConfig(array_replace($webConfig, ['firewall' => 'missing']), $securityConfig), 'A missing named firewall was accepted.');

$customConfig = array_diff_key($webConfig, ['memcached_service' => true]) + [
    'cache_pool' => 'app.auth_cache',
    'lock_factory' => 'app.auth_locks',
    'recovery' => ['reset_ip' => ['limit' => 3, 'interval' => 90]],
    'registration' => ['limit' => 7, 'interval' => 1800],
];
$customRecovery = loadConfig($customConfig);
checkReference($customRecovery->getDefinition('dv_auth.limiter_storage')->getArgument(0), 'app.auth_cache');
$customResetIp = $customRecovery->getDefinition('dv_auth.recovery.reset_ip');
checkReference($customResetIp->getArgument(2), 'app.auth_locks');
check($customResetIp->getArgument(0)['limit'] === 3 && $customResetIp->getArgument(0)['interval'] === '90 seconds', 'Custom reset IP limiter configuration was ignored.');

$customRegistration = $customRecovery->getDefinition('dv_auth.registration.limiter');
check($customRegistration->getArgument(0)['limit'] === 7 && $customRegistration->getArgument(0)['interval'] === '1800 seconds', 'Custom registration rate limit was ignored.');
checkReference($customRegistration->getArgument(2), 'app.auth_locks');

$controllerConfig = ['entity_class' => 'Example\\Entity\\UserOAuth'];
$disabledRegistration = ['registration' => ['enabled' => false]];
$withoutRegistration = loadConfig($webConfig + $disabledRegistration + ['oauth' => $controllerConfig]);
foreach ([RegistrationController::class, RegistrationService::class, RegistrationForm::class, 'dv_auth.registration.limiter'] as $id) {
    check(!$withoutRegistration->hasDefinition($id), 'Disabled registration registered a service: ' . $id);
}
foreach ([LoginController::class, OAuthController::class, RecoveryController::class, AccountController::class] as $id) {
    check($withoutRegistration->hasDefinition($id), 'Disabled registration hid an existing account service: ' . $id);
}
check($withoutRegistration->getDefinition(AuthRouteLoader::class)->getArguments() === [true, false, false, false, false, true], 'Auth route loader ignored disabled registration.');
check($withoutRegistration->getDefinition(LoginController::class)->getArgument('$registrationEnabled') === false, 'Login controller ignored disabled registration.');
check($withoutRegistration->getDefinition(OAuthLogin::class)->getArgument('$allowRegistration') === false, 'OAuth login can register when registration is disabled.');
check($withoutRegistration->getDefinition(UserOAuthService::class)->getArgument('$allowRegistration') === false, 'OAuth account storage can register when registration is disabled.');
expectException(InvalidConfigurationException::class, fn () => loadConfig($webConfig + $disabledRegistration + [
    'oauth' => $controllerConfig + ['allow_registration' => true],
]), 'OAuth registration was accepted with registration disabled.');

$controllerContainer = loadConfig($webConfig + [
    'account_route' => 'profile',
    'oauth' => $controllerConfig + ['continuation' => 'app.oauth_continuation'],
]);
check($controllerContainer->getDefinition(AuthRouteLoader::class)->getArguments() === [true, false, false, false, true, true], 'Auth route loader did not receive the enabled OAuth setting.');
checkReference($controllerContainer->getDefinition(OAuthProviders::class)->getArgument('$locator'), 'dv.oauth.service_locator');
check($controllerContainer->getDefinition(RecoveryController::class)->getArgument('$accountRoute') === 'profile', 'Recovery account route was ignored.');
$pool = $controllerContainer->getDefinition('dv_auth.oauth.state_cache');
check($pool instanceof ChildDefinition && $pool->getParent() === 'cache.adapter.memcached', 'OAuth cache does not use the Memcached adapter.');
check($pool->getTag('cache.pool') === [[
    'provider' => 'app.memcached',
    'default_lifetime' => OAuthStateStore::TTL,
]], 'Memcached OAuth cache pool configuration is incomplete.');
$stateStore = $controllerContainer->getDefinition(OAuthStateStore::class);
checkReference($stateStore->getArgument(0), 'dv_auth.oauth.state_cache');
checkReference($stateStore->getArgument(1), 'dv_auth.lock_factory');
checkReference($controllerContainer->getDefinition(OAuthBrowserState::class)->getArgument(0), OAuthStateStore::class);
checkReference($controllerContainer->getDefinition(OAuthAccountResolver::class)->getArgument(0), 'dv_auth.lock_factory');
$controller = $controllerContainer->getDefinition(OAuthController::class);
check($controller->isAutowired() && !$controller->isAutoconfigured(), 'OAuth controller should use the explicit route import.');
check($controller->hasTag('controller.service_arguments') && $controller->hasTag('container.service_subscriber'), 'OAuth controller service tags are incomplete.');
$repository = $controllerContainer->getDefinition(UserOAuthRepository::class);
checkReference($repository->getArgument(0), 'doctrine');
checkReference($repository->getArgument(3), OAuthProviders::class);
checkReference($controllerContainer->getDefinition(AccountController::class)->getArgument('$oauthRepository'), UserOAuthRepository::class);
check($repository->getArgument(1) === TestUser::class, 'OAuth repository user class was ignored.');
check($repository->getArgument(2) === $controllerConfig['entity_class'], 'OAuth link entity class was ignored.');
$accountStorage = $controllerContainer->getDefinition(UserOAuthService::class);
check($accountStorage->isAutowired(), 'OAuth account service is not autowired.');
check($accountStorage->getArgument('$allowRegistration') === false, 'OAuth storage registration is enabled by default.');
checkReference($controller->getArgument('$accountStorage'), UserOAuthService::class);
checkReference($controller->getArgument('$continuation'), 'app.oauth_continuation');
checkReference($controller->getArgument('$userRepository'), 'app.user_repository');
check($controller->getArgument('$successRoute') === 'homepage', 'OAuth success route was ignored.');
check($controller->getArgument('$accountRoute') === 'profile', 'OAuth account route was ignored.');
$oauthLogin = $controllerContainer->getDefinition(OAuthLogin::class);
checkReference($oauthLogin->getArgument('$accountStorage'), UserOAuthService::class);
check($oauthLogin->getArgument('$allowRegistration') === false, 'OAuth login registration is enabled by default.');
$registration = loadConfig($customConfig + ['oauth' => $controllerConfig + ['allow_registration' => true]]);
check($registration->getDefinition(UserOAuthService::class)->getArgument('$allowRegistration') === true, 'OAuth storage ignored the registration flag.');
check($registration->getDefinition(OAuthLogin::class)->getArgument('$allowRegistration') === true, 'OAuth login ignored the registration flag.');
check($registration->getDefinition(OAuthController::class)->getArgument('$continuation') === null, 'OAuth continuation should be optional.');
checkReference($registration->getDefinition(OAuthStateStore::class)->getArgument(0), 'app.auth_cache');
checkReference($registration->getDefinition(OAuthStateStore::class)->getArgument(1), 'app.auth_locks');

$providerOnly = loadConfig($providerConfig);
$provider = $providerOnly->getDefinition(UserProvider::class);
check($provider->isAutowired(), 'User provider is not autowired.');
check($provider->getArgument('$userClass') === TestUser::class, 'User class was ignored.');
checkReference($provider->getArgument('$repository'), 'app.user_repository');
check(!$providerOnly->hasDefinition(ProgrammaticLogin::class), 'User provider configuration enabled programmatic login.');
check($providerOnly->getDefinition(AccountDeletion::class)->getArgument(1) === null, 'Disabled deletion uses the configured repository.');

$loginOnly = loadConfig(['firewall' => 'main']);
$login = $loginOnly->getDefinition(ProgrammaticLogin::class);
check($login->isAutowired(), 'Programmatic login is not autowired.');
check($login->getArgument('$firewallName') === 'main', 'Firewall configuration was ignored.');
checkReference($login->getArgument('$userChecker'), UserChecker::class);
check(!$loginOnly->hasDefinition(UserProvider::class), 'Programmatic login configuration enabled the user provider.');

$enabled = loadConfig($providerConfig + [
    'firewall' => 'main',
    'account_deletion' => true,
]);
checkReference($enabled->getDefinition(ProgrammaticLogin::class)->getArgument('$userChecker'), UserChecker::class);
check(!$enabled->hasDefinition(AccountDeletionController::class), 'Account deletion controller was registered without web configuration.');
check($enabled->getParameter('dv_auth.account_deletion') === true, 'Account deletion configuration was ignored.');
$command = $enabled->getDefinition(DeleteDueAccountsCommand::class);
check($command->isAutowired() && $command->isAutoconfigured(), 'Cleanup command wiring is incomplete.');
$deletion = $enabled->getDefinition(AccountDeletion::class);
check($deletion->getArgument(0) === true, 'Enabled account deletion service received the wrong flag.');
checkReference($deletion->getArgument(1), 'app.user_repository');

$deletionWeb = loadConfig($webConfig + ['account_deletion' => true, 'account_route' => 'profile']);
check($deletionWeb->getDefinition(AuthRouteLoader::class)->getArguments() === [false, true, false, false, true, true], 'Auth route loader did not receive the enabled deletion setting.');
$deletionController = $deletionWeb->getDefinition(AccountDeletionController::class);
check($deletionController->isAutowired() && $deletionController->hasTag('controller.service_arguments') && $deletionController->hasTag('container.service_subscriber'), 'Account deletion controller service tags are incomplete.');
check($deletionController->getArgument('$accountRoute') === 'profile', 'Account deletion did not receive the configured account route.');
check(loadConfig($webConfig + ['account_deletion' => true])->getDefinition(AccountDeletionController::class)->getArgument('$accountRoute') === 'user-account', 'Account deletion default account route was ignored.');

foreach ([
    ['user_class' => TestUser::class],
    ['user_repository' => 'app.user_repository'],
    ['account_deletion' => true],
    ['user_checker' => 'app.user_checker'],
    ...array_map(static fn (string $key): array => array_diff_key($webConfig, [$key => true]), array_keys($webConfig)),
    array_replace($webConfig, ['memcached_service' => '  ']),
    $webConfig + ['cache_pool' => 'app.auth_cache', 'lock_factory' => 'app.auth_locks'],
    $webConfig + ['recovery' => ['enabled' => false]],
    $webConfig + ['registration' => ['enabled' => 'false']],
    $webConfig + ['registration' => ['limit' => 0]],
    $webConfig + ['registration' => ['interval' => 0]],
    $providerConfig + ['registration' => ['limit' => 5]],
    $webConfig + ['recovery' => ['resend' => ['limit' => 0]]],
    $webConfig + ['recovery' => ['reset_email' => ['interval' => 0]]],
    $webConfig + ['oauth' => []],
    $webConfig + ['oauth' => null],
    $webConfig + ['oauth' => ['entity_class' => '  ']],
    $webConfig + ['oauth' => $controllerConfig + ['memcached_service' => 'app.memcached']],
    $providerConfig + ['oauth' => $controllerConfig],
    array_diff_key($customConfig, ['lock_factory' => true]),
    array_diff_key($customConfig, ['cache_pool' => true]),
    ['email' => []],
    ['email' => null],
    ['email' => array_replace($emailConfig, ['project_name' => '  '])],
] as $invalid) {
    expectException(InvalidConfigurationException::class, fn () => loadConfig($invalid), 'Invalid configuration was accepted.');
}

$passkeyConfig = ['entity_class' => 'Example\\Entity\\UserPasskey', 'rp_id' => 'example.com'];
expectException(InvalidConfigurationException::class, fn () => loadConfig($webConfig + $disabledRegistration + [
    'passkey' => $passkeyConfig + ['allow_registration' => true],
]), 'Passkey registration was accepted with registration disabled.');
$passkeyLinking = $webConfig + ['passkey' => $passkeyConfig + ['allow_linking' => true]];
$passkeyRegistration = $customConfig + ['passkey' => [
    'allow_registration' => true,
    'origins' => ['http://localhost:8000'],
] + array_replace($passkeyConfig, ['rp_id' => 'localhost'])];

$disabledPasskeys = loadConfig($webConfig + ['passkey' => []]);
foreach ([PasskeyAuthenticator::class, PasskeyController::class, PasskeyService::class, UserPasskeyRepository::class] as $definition) {
    check(!$disabledPasskeys->hasDefinition($definition), 'Disabled passkeys registered a service.');
}
check($disabledPasskeys->getDefinition(LoginController::class)->getArgument('$passkeyLogin') === false, 'Disabled passkeys are exposed on login.');
expectException(InvalidConfigurationException::class, fn () => loadConfig($webConfig + ['passkey' => ['allow_linking' => true]]), 'Passkeys were enabled without an entity and RP ID.');
expectException(InvalidConfigurationException::class, fn () => loadConfig($providerConfig + ['passkey' => $passkeyConfig + ['allow_linking' => true]]), 'Passkeys were enabled without web authentication.');
expectException(InvalidConfigurationException::class, fn () => loadConfig($webConfig + ['passkey' => $passkeyConfig + ['origins' => []]]), 'An explicitly empty origin list was accepted.');

$mailLessPasskeys = loadConfig($webWithoutEmail + [
    'passkey' => $passkeyConfig + ['allow_registration' => true],
    'oauth' => $controllerConfig + ['allow_registration' => true],
], emailBundleRegistered: false);
check($mailLessPasskeys->getDefinition(LoginController::class)->getArgument('$passkeyLogin') === true, 'Passkey login was disabled without DvEmailBundle.');
check(!$mailLessPasskeys->hasDefinition(RegistrationController::class), 'Passkey registration was enabled without DvEmailBundle.');
check($mailLessPasskeys->getDefinition(PasskeyConfiguration::class)->getArgument(1) === 'example.com', 'Passkey display name did not fall back to the RP ID.');
check($mailLessPasskeys->getDefinition(PasskeyService::class)->getArgument('$mailer') === null, 'Passkeys received a mailer without DvEmailBundle.');
check($mailLessPasskeys->getDefinition(UserOAuthService::class)->getArgument('$authMailer') === null, 'OAuth links received a mailer without DvEmailBundle.');
check($mailLessPasskeys->getDefinition(UserOAuthService::class)->getArgument('$allowRegistration') === false, 'OAuth links accepted new users without DvEmailBundle.');
check($mailLessPasskeys->getDefinition(OAuthLogin::class)->getArgument('$allowRegistration') === false, 'OAuth login accepted new users without DvEmailBundle.');
checkReference($mailLessPasskeys->getDefinition('dv_auth.limiter_storage')->getArgument(0), 'dv_auth.limiter_cache');
$explicitName = loadConfig($webConfig + ['passkey' => $passkeyConfig + ['allow_linking' => true, 'rp_name' => ' Auth ']]);
check($explicitName->getDefinition(PasskeyConfiguration::class)->getArgument(1) === 'Auth', 'Explicit passkey display name was ignored.');

$linking = loadConfig($passkeyLinking);
check($linking->getDefinition(AuthRouteLoader::class)->getArguments() === [false, false, true, false, true, true], 'Passkey linking implicitly enabled registration.');
check($linking->getDefinition(PasskeyConfiguration::class)->getArguments() === ['example.com', 'Example', ['https://example.com']], 'Passkeys did not receive default RP configuration.');
check($linking->getDefinition(RegistrationController::class)->getArgument('$passkeys') === null, 'Disabled passkey registration received the passkey service.');
checkReference($linking->getDefinition(PasskeyChallengeStore::class)->getArgument(0), 'dv_auth.passkey.challenge_cache');
checkReference($linking->getDefinition(PasskeyChallengeStore::class)->getArgument(1), 'dv_auth.lock_factory');
checkReference($linking->getDefinition(PasskeyChallengeStore::class)->getArgument(2), PasskeyConfiguration::class);
checkReference($linking->getDefinition(UserPasskeyRepository::class)->getArgument(3), 'app.user_repository');
checkReference($linking->getDefinition(PasskeyAuthenticator::class)->getArgument('$loginLimiter'), 'dv_auth.passkey.login_limiter');
checkReference($linking->getDefinition(ProgrammaticLogin::class)->getArgument('$sessionAuthenticationStrategy'), SessionAuthenticationStrategyInterface::class);

$linkingWithoutRegistration = loadConfig($passkeyLinking + $disabledRegistration);
check($linkingWithoutRegistration->getDefinition(AuthRouteLoader::class)->getArguments() === [false, false, true, false, false, true], 'Disabled registration hid passkey linking routes.');
check($linkingWithoutRegistration->getDefinition(LoginController::class)->getArgument('$passkeyLogin') === true, 'Disabled registration hid passkey login.');

$registrationOnly = loadConfig($passkeyRegistration);
check($registrationOnly->getDefinition(AuthRouteLoader::class)->getArguments() === [false, false, false, true, true, true], 'Passkey registration implicitly enabled linking.');
check($registrationOnly->getDefinition(AccountController::class)->getArgument('$allowPasskeyLinking') === false, 'Registration-only profiles can link passkeys.');
checkReference($registrationOnly->getDefinition(AccountController::class)->getArgument('$passkeys'), PasskeyService::class);
checkReference($registrationOnly->getDefinition(RegistrationController::class)->getArgument('$passkeys'), PasskeyService::class);
check($registrationOnly->getDefinition(PasskeyConfiguration::class)->getArguments() === ['localhost', 'Example', ['http://localhost:8000']], 'Passkeys ignored explicitly configured origins.');
checkReference($registrationOnly->getDefinition(PasskeyChallengeStore::class)->getArgument(0), 'app.auth_cache');
checkReference($registrationOnly->getDefinition(PasskeyChallengeStore::class)->getArgument(1), 'app.auth_locks');

$firewalls = loadSecurityConfig($passkeyLinking, $securityConfig, ['firewalls' => ['main' => ['custom_authenticators' => ['app.authenticator']]]])['firewalls'];
check(array_keys($firewalls) === ['dev', 'other', 'main'], 'Passkeys changed firewall order.');
check(!isset($firewalls['other']['custom_authenticators']), 'Passkeys were registered on an unrelated firewall.');
check($firewalls['main']['custom_authenticators'] === ['app.authenticator', PasskeyAuthenticator::class], 'Passkeys did not retain other custom authenticators.');
check($firewalls['main']['entry_point'] === 'form_login', 'Passkeys displaced the login form as the entry point.');
expectException(InvalidConfigurationException::class, fn () => loadSecurityConfig($passkeyLinking, $securityConfig, ['firewalls' => ['main' => ['stateless' => true]]]), 'Passkeys were enabled on a stateless firewall.');

$noMailCsrfContainer = new ContainerBuilder();
$noMailCsrfContainer->setParameter('kernel.environment', 'test');
$noMailCsrfContainer->setParameter('kernel.build_dir', sys_get_temp_dir());
$noMailCsrfContainer->setParameter('kernel.bundles', []);
$noMailCsrfContainer->registerExtension(new FrameworkExtension());
$noMailCsrfContainer->registerExtension($extension);
$noMailCsrfContainer->loadFromExtension('dv_auth', $webWithoutEmail);
$extension->prepend($noMailCsrfContainer);
check($noMailCsrfContainer->getExtensionConfig('framework') === [], 'Authentication without DvEmailBundle prepended mail CSRF configuration.');

$badgeConfig = ['badge' => ['provider' => ' app.badge_provider ']];
$passwordWebConfig = $providerConfig + ['firewall' => 'main', 'success_route' => 'homepage'];
$passwordWeb = loadConfig($passwordWebConfig, emailBundleRegistered: false);
check($passwordWeb->hasDefinition(LoginController::class), 'Password login requires shared storage.');
check(!$passwordWeb->hasDefinition('dv_auth.limiter_storage'), 'Password login registered shared limiter storage.');

$badgeWebConfig = $passwordWebConfig + $badgeConfig;
$badgeWeb = loadConfig($badgeWebConfig, emailBundleRegistered: false);
checkReference($badgeWeb->getDefinition(BadgeAuthenticator::class)->getArgument('$provider'), 'app.badge_provider');
checkReference($badgeWeb->getDefinition(BadgeAuthenticator::class)->getArgument('$limiter'), 'limiter.badge_login');
check($badgeWeb->getDefinition(BadgeController::class)->hasTag('controller.service_arguments'), 'Badge controller service tags are incomplete.');
check($badgeWeb->getDefinition(LoginController::class)->getArgument('$badgeLogin') === true, 'Badge login was hidden.');
check($badgeWeb->getDefinition(AuthRouteLoader::class)->getArgument('$badge') === true, 'Route loader did not receive the badge setting.');
check(!$badgeWeb->hasDefinition('dv_auth.lock_store') && !$badgeWeb->hasDefinition('dv_auth.limiter_storage'), 'Badge configuration registered shared storage.');
expectException(InvalidConfigurationException::class, fn () => loadConfig($badgeWebConfig + ['cache_pool' => 'cache.app'], emailBundleRegistered: false), 'Incomplete shared storage configuration was accepted.');
expectException(InvalidConfigurationException::class, fn () => loadConfig($badgeWebConfig + ['oauth' => $controllerConfig], emailBundleRegistered: false), 'OAuth was enabled without shared storage.');
expectException(InvalidConfigurationException::class, fn () => loadConfig($badgeWebConfig + ['passkey' => $passkeyConfig + ['allow_linking' => true]], emailBundleRegistered: false), 'Passkeys were enabled without shared storage.');
expectException(InvalidConfigurationException::class, fn () => loadConfig($badgeWebConfig + ['email' => $emailConfig]), 'Email was enabled without shared storage.');
check($recovery->getDefinition(LoginController::class)->getArgument('$badgeLogin') === false, 'Badge login is enabled by default.');
check(!$recovery->hasDefinition(BadgeAuthenticator::class) && !$recovery->hasDefinition(BadgeController::class), 'Disabled badge login registered a service.');
expectException(InvalidConfigurationException::class, fn () => loadConfig($providerConfig + $badgeConfig), 'Badge login was accepted without web authentication.');
expectException(InvalidConfigurationException::class, fn () => loadConfig(array_replace($badgeWebConfig, ['badge' => []]), emailBundleRegistered: false), 'Badge login was accepted without a provider.');

$badgeRoute = loadAuthRoutes(badge: true)->get(BadgeAuthenticator::ROUTE);
check($badgeRoute?->getPath() === '/login/badge' && $badgeRoute->getMethods() === ['POST'], 'Badge login route did not match POST /login/badge.');
check(loadAuthRoutes()->get(BadgeAuthenticator::ROUTE) === null, 'Disabled badge login registered a route.');

$firewalls = loadSecurityConfig($passkeyLinking + $badgeConfig, $securityConfig, [
    'firewalls' => ['main' => ['custom_authenticators' => ['app.authenticator', BadgeAuthenticator::class]]],
])['firewalls'];
check(array_keys($firewalls) === ['dev', 'other', 'main'], 'Badge login changed firewall order.');
check(!isset($firewalls['other']['custom_authenticators']), 'Badge login was registered on an unrelated firewall.');
check($firewalls['main']['custom_authenticators'] === ['app.authenticator', BadgeAuthenticator::class, PasskeyAuthenticator::class], 'Badge login did not preserve or deduplicate custom authenticators.');
check($firewalls['main']['entry_point'] === 'form_login', 'Badge login displaced the login form as the entry point.');
expectException(InvalidConfigurationException::class, fn () => loadSecurityConfig($badgeWebConfig, $securityConfig, [
    'firewalls' => ['main' => ['stateless' => true]],
]), 'Badge login was enabled on a stateless firewall.');

$framework = new FrameworkExtension();
$badgeWeb->setParameter('kernel.debug', false);
$badgeWeb->registerExtension($framework);
$badgeWeb->registerExtension($extension);
$badgeWeb->loadFromExtension('dv_auth', $badgeWebConfig);
$badgeWeb->loadFromExtension('framework', ['rate_limiter' => [
    'badge_login' => ['cache_pool' => 'app.badge_cache'],
    'other' => ['policy' => 'no_limit'],
]]);
$extension->prepend($badgeWeb);
$frameworkConfigs = $badgeWeb->getExtensionConfig('framework');
$limiters = (new Processor())->processConfiguration($framework->getConfiguration($frameworkConfigs, $badgeWeb), $frameworkConfigs)['rate_limiter']['limiters'];
check($limiters['badge_login']['policy'] === 'fixed_window' && $limiters['badge_login']['limit'] === 30 && $limiters['badge_login']['interval'] === '1 minute', 'Badge limiter defaults are incorrect.');
check($limiters['badge_login']['cache_pool'] === 'app.badge_cache' && isset($limiters['other']), 'Badge limiter did not preserve host framework rate limiter configuration.');

$bundle = new DvAuthBundle();
$badgeWeb->register('security.authenticator.remember_me_handler.other');
$bundle->process($badgeWeb);
check($badgeWeb->getDefinition(LoginController::class)->getArgument('$rememberMe') === false, 'Login displayed remember-me from an unrelated firewall.');
$badgeWeb->register('security.authenticator.remember_me_handler.main');
$bundle->process($badgeWeb);
check($badgeWeb->getDefinition(LoginController::class)->getArgument('$rememberMe') === true, 'Login hid configured remember-me.');

$tokenStorage = new TokenStorage();
$login = new ProgrammaticLogin($tokenStorage, null, new UserChecker(), 'main');
$user = new TestUser();
$login->authenticate($user, rememberMe: true);
check($tokenStorage->getToken()?->getUser() === $user, 'Programmatic login failed without a remember-me handler.');

echo "Auth configuration checks passed.\n";
