<?php

namespace Druidvav\AuthBundle\Tests;

use Druidvav\AuthBundle\Command\DeleteDueAccountsCommand;
use Druidvav\AuthBundle\Controller\OAuthController;
use Druidvav\AuthBundle\Deletion\AccountDeletion;
use Druidvav\AuthBundle\DvAuthBundle;
use Druidvav\AuthBundle\Email\AccountEmailFactory;
use Druidvav\AuthBundle\Email\AuthMailer;
use Druidvav\AuthBundle\Email\EmailContext;
use Druidvav\AuthBundle\OAuth\OAuthAccountResolver;
use Druidvav\AuthBundle\OAuth\OAuthBrowserState;
use Druidvav\AuthBundle\OAuth\OAuthLogin;
use Druidvav\AuthBundle\OAuth\OAuthStateStore;
use Druidvav\AuthBundle\OAuth\UserOAuthService;
use Druidvav\AuthBundle\Repository\UserOAuthRepository;
use Druidvav\AuthBundle\Security\ProgrammaticLogin;
use Druidvav\AuthBundle\Security\UserChecker;
use Druidvav\AuthBundle\Security\UserProvider;
use Symfony\Component\Config\Definition\Exception\InvalidConfigurationException;
use Symfony\Component\DependencyInjection\ChildDefinition;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Reference;
use Symfony\Component\Lock\LockFactory;
use Symfony\Component\Lock\Store\MemcachedStore;

require __DIR__ . '/bootstrap.php';

function loadConfig(array $config = []): ContainerBuilder
{
    $container = new ContainerBuilder();
    $container->setParameter('kernel.environment', 'test');
    $container->setParameter('kernel.build_dir', sys_get_temp_dir());
    (new DvAuthBundle())->getContainerExtension()->load([$config], $container);

    return $container;
}

function checkReference(mixed $argument, string $id): void
{
    check($argument instanceof Reference && (string) $argument === $id, sprintf('Expected reference to "%s".', $id));
}

$default = loadConfig();
check(!$default->hasDefinition(UserProvider::class), 'User provider was registered without user configuration.');
check(!$default->hasDefinition(ProgrammaticLogin::class), 'Programmatic login was registered without a firewall.');
check(!$default->hasDefinition(DeleteDueAccountsCommand::class), 'Cleanup command was registered while account deletion is disabled.');
check($default->getParameter('dv_auth.account_deletion') === false, 'Account deletion is enabled by default.');
$deletion = $default->getDefinition(AccountDeletion::class);
check($deletion->getArgument(0) === false, 'Disabled account deletion service received the wrong flag.');
check($deletion->getArgument(1) === null, 'Disabled account deletion service received a repository.');
checkReference($deletion->getArgument(2), AuthMailer::class);
check(!$default->hasDefinition(EmailContext::class), 'Email context was registered without email configuration.');
check($default->getDefinition(AccountEmailFactory::class)->getArgument('$emailContext') === null, 'Email factory received a context without email configuration.');

check(!$default->hasDefinition(OAuthStateStore::class), 'OAuth state was registered without OAuth configuration.');
check(!$default->hasDefinition(OAuthBrowserState::class), 'OAuth browser state was registered without OAuth configuration.');
check(!$default->hasDefinition(OAuthAccountResolver::class), 'OAuth account resolver was registered without OAuth configuration.');
check(!$default->hasAlias('dv_auth.oauth.lock_factory'), 'OAuth lock factory alias was registered without OAuth configuration.');
check(!$default->hasDefinition(OAuthController::class), 'OAuth controller was registered without OAuth configuration.');
check(!$default->hasDefinition(UserOAuthRepository::class), 'OAuth repository was registered without OAuth configuration.');
check(!$default->hasDefinition(UserOAuthService::class), 'OAuth account service was registered without OAuth configuration.');

$oauthConfig = [
    'cache_pool' => 'app.oauth_state_cache',
    'lock_factory' => 'app.oauth_lock_factory',
];
$oauth = loadConfig(['oauth' => $oauthConfig]);
check((string) $oauth->getAlias('dv_auth.oauth.lock_factory') === $oauthConfig['lock_factory'], 'The OAuth lock factory alias targets the wrong service.');
$stateStore = $oauth->getDefinition(OAuthStateStore::class);
checkReference($stateStore->getArgument(0), $oauthConfig['cache_pool']);
checkReference($stateStore->getArgument(1), 'dv_auth.oauth.lock_factory');
checkReference($oauth->getDefinition(OAuthBrowserState::class)->getArgument(0), OAuthStateStore::class);
checkReference($oauth->getDefinition(OAuthAccountResolver::class)->getArgument(0), 'dv_auth.oauth.lock_factory');
check(!$oauth->hasDefinition(OAuthController::class), 'OAuth controller was registered without an entity class.');
check(!$oauth->hasDefinition(UserOAuthRepository::class), 'OAuth repository was registered for state-only configuration.');
check(!$oauth->hasDefinition(UserOAuthService::class), 'OAuth account service was registered for state-only configuration.');

$memcached = loadConfig(['oauth' => ['memcached_service' => 'app.memcached']]);
$pool = $memcached->getDefinition('dv_auth.oauth.state_cache');
check($pool instanceof ChildDefinition && $pool->getParent() === 'cache.adapter.memcached', 'OAuth cache does not use the Memcached adapter.');
check($pool->getTag('cache.pool') === [[
    'provider' => 'app.memcached',
    'default_lifetime' => OAuthStateStore::TTL,
]], 'Memcached OAuth cache pool configuration is incomplete.');
$lockStore = $memcached->getDefinition('dv_auth.oauth.lock_store');
check($lockStore->getClass() === MemcachedStore::class, 'OAuth locks do not use the Memcached store.');
checkReference($lockStore->getArgument(0), 'app.memcached');
$lockFactory = $memcached->getDefinition('dv_auth.oauth.lock_factory');
check($lockFactory->getClass() === LockFactory::class, 'OAuth lock factory definition is invalid.');
checkReference($lockFactory->getArgument(0), 'dv_auth.oauth.lock_store');
checkReference($memcached->getDefinition(OAuthStateStore::class)->getArgument(0), 'dv_auth.oauth.state_cache');
checkReference($memcached->getDefinition(OAuthStateStore::class)->getArgument(1), 'dv_auth.oauth.lock_factory');
checkReference($memcached->getDefinition(OAuthAccountResolver::class)->getArgument(0), 'dv_auth.oauth.lock_factory');

foreach (array_keys($oauthConfig) as $field) {
    $incomplete = $oauthConfig;
    unset($incomplete[$field]);
    expectException(InvalidConfigurationException::class, fn () => loadConfig(['oauth' => $incomplete]), 'Incomplete OAuth configuration was accepted.');
    expectException(InvalidConfigurationException::class, fn () => loadConfig(['oauth' => array_replace($oauthConfig, [$field => '  '])]), 'Blank OAuth service ID was accepted.');
}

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
$controllerConfig = [
    'memcached_service' => 'app.memcached',
    'entity_class' => 'Example\Entity\UserOAuth',
    'success_route' => 'homepage',
];
$controllerContainer = loadConfig($providerConfig + [
    'firewall' => 'main',
    'oauth' => $controllerConfig + [
        'continuation' => 'app.oauth_continuation',
        'account_route' => 'profile',
    ],
]);
$controller = $controllerContainer->getDefinition(OAuthController::class);
check($controller->isAutowired() && !$controller->isAutoconfigured(), 'OAuth controller should use the explicit route import.');
check($controller->hasTag('controller.service_arguments') && $controller->hasTag('container.service_subscriber'), 'OAuth controller service tags are incomplete.');
$repository = $controllerContainer->getDefinition(UserOAuthRepository::class);
checkReference($repository->getArgument(0), 'doctrine');
check($repository->getArgument(1) === TestUser::class, 'OAuth repository user class was ignored.');
check($repository->getArgument(2) === $controllerConfig['entity_class'], 'OAuth link entity class was ignored.');
$accountStorage = $controllerContainer->getDefinition(UserOAuthService::class);
check($accountStorage->isAutowired(), 'OAuth account service is not autowired.');
check($accountStorage->getArgument('$allowRegistration') === false, 'OAuth storage registration is enabled by default.');
checkReference($controller->getArgument('$accountStorage'), UserOAuthService::class);
checkReference($controller->getArgument('$continuation'), 'app.oauth_continuation');
checkReference($controller->getArgument('$userRepository'), 'app.user_repository');
check($controller->getArgument('$firewallName') === 'main', 'OAuth controller firewall configuration was ignored.');
check($controller->getArgument('$successRoute') === 'homepage', 'OAuth success route was ignored.');
check($controller->getArgument('$loginRoute') === 'user-login', 'OAuth default login route was ignored.');
check($controller->getArgument('$accountRoute') === 'profile', 'OAuth account route was ignored.');
$oauthLogin = $controllerContainer->getDefinition(OAuthLogin::class);
checkReference($oauthLogin->getArgument('$accountStorage'), UserOAuthService::class);
check($oauthLogin->getArgument('$allowRegistration') === false, 'OAuth login registration is enabled by default.');
$registration = loadConfig($providerConfig + [
    'firewall' => 'main',
    'email' => $emailConfig,
    'oauth' => $controllerConfig + ['allow_registration' => true],
]);
check($registration->getDefinition(UserOAuthService::class)->getArgument('$allowRegistration') === true, 'OAuth storage ignored the registration flag.');
check($registration->getDefinition(OAuthLogin::class)->getArgument('$allowRegistration') === true, 'OAuth login ignored the registration flag.');
$controllerWithoutContinuation = loadConfig($providerConfig + ['firewall' => 'main', 'oauth' => $controllerConfig]);
check($controllerWithoutContinuation->getDefinition(OAuthController::class)->getArgument('$continuation') === null, 'OAuth continuation should be optional.');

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
check($enabled->getParameter('dv_auth.account_deletion') === true, 'Account deletion configuration was ignored.');
$command = $enabled->getDefinition(DeleteDueAccountsCommand::class);
check($command->isAutowired() && $command->isAutoconfigured(), 'Cleanup command wiring is incomplete.');
$deletion = $enabled->getDefinition(AccountDeletion::class);
check($deletion->getArgument(0) === true, 'Enabled account deletion service received the wrong flag.');
checkReference($deletion->getArgument(1), 'app.user_repository');

foreach ([
    ['user_class' => TestUser::class],
    ['user_repository' => 'app.user_repository'],
    ['account_deletion' => true],
    ['user_checker' => 'app.user_checker'],
    ['oauth' => []],
    ['oauth' => null],
    ['oauth' => ['memcached_service' => '  ']],
    ['oauth' => $oauthConfig + ['memcached_service' => 'app.memcached']],
    ['oauth' => $controllerConfig],
    $providerConfig + ['oauth' => $controllerConfig],
    $providerConfig + ['firewall' => 'main', 'oauth' => array_diff_key($controllerConfig, ['success_route' => true])],
    ['oauth' => $oauthConfig + ['continuation' => 'app.oauth_continuation']],
    ['oauth' => $oauthConfig + ['allow_registration' => true]],
    ['oauth' => $oauthConfig + ['account_storage' => 'app.oauth_accounts']],
    $providerConfig + ['firewall' => 'main', 'oauth' => $controllerConfig + ['allow_registration' => true]],
    ['email' => []],
    ['email' => null],
    ['email' => array_replace($emailConfig, ['project_name' => '  '])],
] as $invalid) {
    expectException(InvalidConfigurationException::class, fn () => loadConfig($invalid), 'Invalid configuration was accepted.');
}

echo "Auth configuration checks passed.\n";
