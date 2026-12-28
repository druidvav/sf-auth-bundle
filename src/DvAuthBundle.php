<?php

namespace Druidvav\AuthBundle;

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
use Druidvav\AuthBundle\Security\PasswordGenerator;
use Druidvav\AuthBundle\Security\ProgrammaticLogin;
use Druidvav\AuthBundle\Security\UserChecker;
use Druidvav\AuthBundle\Security\UserProvider;
use Druidvav\DvEmailBundle\DvEmailBundle;
use Symfony\Component\Config\Definition\Configurator\DefinitionConfigurator;
use Symfony\Component\Config\Definition\Exception\InvalidConfigurationException;
use Symfony\Component\Config\Definition\Processor;
use Symfony\Component\DependencyInjection\Compiler\CompilerPassInterface;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Loader\Configurator\ContainerConfigurator;
use Symfony\Component\DependencyInjection\Loader\Configurator\ServicesConfigurator;
use Symfony\Component\HttpClient\HttpClient;
use Symfony\Component\HttpKernel\Bundle\AbstractBundle;
use Symfony\Component\HttpKernel\KernelEvents;
use Symfony\Component\Lock\LockFactory;
use Symfony\Component\Lock\Store\MemcachedStore;
use Symfony\Component\RateLimiter\RateLimiterFactory;
use Symfony\Component\RateLimiter\Storage\CacheStorage;
use Symfony\Component\Security\Http\Session\SessionAuthenticationStrategyInterface;
use Symfony\Contracts\HttpClient\HttpClientInterface;

use function Symfony\Component\DependencyInjection\Loader\Configurator\service;

final class DvAuthBundle extends AbstractBundle implements CompilerPassInterface
{
    private const array REGISTRATION_LIMIT = ['limit' => 5, 'interval' => 3600];

    private const array RECOVERY_LIMITS = [
        'reset_ip' => ['limit' => 2, 'interval' => 600],
        'reset_email' => ['limit' => 2, 'interval' => 600],
        'resend' => ['limit' => 6, 'interval' => 86400],
    ];

    public function build(ContainerBuilder $container): void
    {
        parent::build($container);
        $container->addCompilerPass($this);
    }

    public function configure(DefinitionConfigurator $definition): void
    {
        $root = $definition->rootNode();
        $root->validate()
            ->ifTrue(static fn (array $config): bool => ($config['user_class'] === null) !== ($config['user_repository'] === null))
            ->thenInvalid('Configure "user_class" and "user_repository" together.');
        $root->validate()
            ->ifTrue(static fn (array $config): bool => $config['account_deletion'] && $config['user_repository'] === null)
            ->thenInvalid('Configure "user_class" and "user_repository" to enable "account_deletion".');
        $root->validate()
            ->ifTrue(static function (array $config): bool {
                if (isset($config['success_route'])) {
                    return !isset($config['user_repository'], $config['firewall']);
                }

                return isset($config['oauth']) || isset($config['recovery']) || isset($config['registration']) || isset($config['turnstile'])
                    || isset($config['account_route']) || isset($config['memcached_service'])
                    || isset($config['cache_pool']) || isset($config['lock_factory']) || isset($config['badge'])
                    || self::passkeysEnabled($config);
            })
            ->thenInvalid('Configure "user_class", "user_repository", "firewall", "success_route" for web authentication.');
        $root->validate()
            ->ifTrue(static fn (array $config): bool => !($config['registration']['enabled'] ?? true)
                && (($config['oauth']['allow_registration'] ?? false) || ($config['passkey']['allow_registration'] ?? false)))
            ->thenInvalid('Set "oauth.allow_registration" and "passkey.allow_registration" to false when "registration.enabled" is false.');

        $children = $root->children();
        foreach ([
            'user_class' => 'Account user class.',
            'user_repository' => 'Account user repository service ID.',
            'firewall' => 'Firewall name for programmatic login and web authentication.',
            'success_route' => 'App route used after login and email confirmation.',
            'account_route' => 'App account route. Defaults to user-account.',
            'memcached_service' => 'Shared Memcached service ID for web authentication.',
            'cache_pool' => 'Shared cache pool service ID for web authentication.',
            'lock_factory' => 'Shared lock factory service ID for web authentication.',
        ] as $name => $description) {
            $children->stringNode($name)
                ->info($description)
                ->beforeNormalization()->ifString()->then(trim(...))->end()
                ->cannotBeEmpty()
                ->defaultNull();
        }
        $children->booleanNode('account_deletion')
            ->info('Enable account deletion scheduling, cancellation and cleanup.')
            ->defaultFalse();
        $children->integerNode('activation_lifetime')
            ->info('Email confirmation link lifetime in seconds.')
            ->min(1)
            ->defaultValue(AccountLinkSigner::DEFAULT_ACTIVATION_LIFETIME);
        $children->integerNode('restore_lifetime')
            ->info('Password reset link lifetime in seconds.')
            ->min(1)
            ->defaultValue(AccountLinkSigner::DEFAULT_RESTORE_LIFETIME);

        $registration = $children->arrayNode('registration')->children();
        $registration->booleanNode('enabled')
            ->info('Enable self-registration.')
            ->defaultTrue();
        $registration->integerNode('limit')->min(1)->defaultValue(self::REGISTRATION_LIMIT['limit']);
        $registration->integerNode('interval')->info('Fixed window duration in seconds.')->min(1)->defaultValue(self::REGISTRATION_LIMIT['interval']);

        $turnstile = $children->arrayNode('turnstile')
            ->info('Require a Cloudflare Turnstile challenge for email and password registration.')
            ->children();
        foreach (['site_key', 'secret_key'] as $name) {
            $turnstile->stringNode($name)
                ->beforeNormalization()->ifString()->then(trim(...))->end()
                ->isRequired()
                ->cannotBeEmpty();
        }

        $recovery = $children->arrayNode('recovery')->children();
        foreach (self::RECOVERY_LIMITS as $name => $defaults) {
            $limiter = $recovery->arrayNode($name)->addDefaultsIfNotSet()->children();
            $limiter->integerNode('limit')->min(1)->defaultValue($defaults['limit']);
            $limiter->integerNode('interval')->info('Fixed window duration in seconds.')->min(1)->defaultValue($defaults['interval']);
        }

        $badge = $children->arrayNode('badge')->children();
        $badge->stringNode('provider')
            ->info('Badge user provider service ID.')
            ->beforeNormalization()->ifString()->then(trim(...))->end()
            ->isRequired()
            ->cannotBeEmpty();

        $oauth = $children->arrayNode('oauth')->children();
        $oauth->stringNode('entity_class')
            ->info('Doctrine entity class for OAuth account links.')
            ->beforeNormalization()->ifString()->then(trim(...))->end()
            ->isRequired()
            ->cannotBeEmpty();
        $oauth->booleanNode('allow_registration')
            ->info('Allow account creation through OAuth.')
            ->defaultFalse();
        $oauth->stringNode('continuation')
            ->info('Optional OAuth login continuation service ID.')
            ->beforeNormalization()->ifString()->then(trim(...))->end()
            ->cannotBeEmpty()
            ->defaultNull();

        $passkey = $children->arrayNode('passkey');
        $passkey->validate()
            ->ifTrue(static fn (array $config): bool => ($config['allow_linking'] || $config['allow_registration'])
                && !isset($config['entity_class'], $config['rp_id']))
            ->thenInvalid('Configure "entity_class" and "rp_id" to enable passkeys.');

        $passkeyChildren = $passkey->children();
        $passkeyChildren->booleanNode('allow_linking')
            ->info('Allow signed-in users to add a passkey to their account.')
            ->defaultFalse();
        $passkeyChildren->booleanNode('allow_registration')
            ->info('Allow creating an account using a passkey.')
            ->defaultFalse();
        $passkeyChildren->stringNode('entity_class')
            ->info('Doctrine entity class for user passkeys.')
            ->beforeNormalization()->ifString()->then(trim(...))->end()
            ->cannotBeEmpty()
            ->defaultNull();
        $passkeyChildren->stringNode('rp_id')
            ->info('WebAuthn relying-party ID.')
            ->beforeNormalization()->ifString()->then(trim(...))->end()
            ->cannotBeEmpty()
            ->defaultNull();
        $passkeyChildren->stringNode('rp_name')
            ->info('WebAuthn relying-party display name. Defaults to email.project_name or rp_id.')
            ->beforeNormalization()->ifString()->then(trim(...))->end()
            ->cannotBeEmpty()
            ->defaultNull();
        $passkeyChildren->arrayNode('origins')
            ->info('Allowed WebAuthn origins. Defaults to https:// followed by rp_id.')
            ->defaultNull()
            ->requiresAtLeastOneElement()
            ->stringPrototype()
                ->beforeNormalization()->ifString()->then(trim(...))->end()
                ->cannotBeEmpty();

        $email = $children->arrayNode('email')->children();
        $email->stringNode('project_name')
            ->info('Project name for account emails.')
            ->beforeNormalization()->ifString()->then(trim(...))->end()
            ->isRequired()
            ->cannotBeEmpty();
        $email->stringNode('project_domain')
            ->info('Project domain for account emails.')
            ->beforeNormalization()->ifString()->then(trim(...))->end()
            ->isRequired()
            ->cannotBeEmpty();
        $email->stringNode('support_email')
            ->info('Support address for account emails.')
            ->beforeNormalization()->ifString()->then(trim(...))->end()
            ->isRequired()
            ->cannotBeEmpty();
    }

    public function prependExtension(ContainerConfigurator $configurator, ContainerBuilder $container): void
    {
        $config = array_replace_recursive([], ...$container->getExtensionConfig('dv_auth'));
        if (!isset($config['success_route'])) {
            return;
        }

        $badge = isset($config['badge']);
        if ($container->hasExtension('security') && is_string($config['firewall'] ?? null)) {
            $firewall = $container->getParameterBag()->resolveValue($config['firewall']);
            if (is_string($firewall) && trim($firewall) !== '') {
                $this->appendSecurityConfig($configurator, $container, trim($firewall), self::passkeysEnabled($config), $badge);
            }
        }

        if (!$container->hasExtension('framework')) {
            return;
        }

        if ($badge) {
            $configurator->extension('framework', [
                'rate_limiter' => ['badge_login' => [
                    'policy' => 'fixed_window',
                    'limit' => 30,
                    'interval' => '1 minute',
                ]],
            ], prepend: true);
        }

        if (!self::emailBundleRegistered($container)) {
            return;
        }

        $tokenId = 'user-confirm-resend';
        foreach ($container->getExtensionConfig('framework') as $config) {
            $csrfProtection = $container->getParameterBag()->resolveValue($config['csrf_protection'] ?? null);
            if (is_array($csrfProtection) && in_array($tokenId, Processor::normalizeConfig($csrfProtection, 'stateless_token_id'), true)) {
                return;
            }
        }

        $configurator->extension('framework', [
            'csrf_protection' => ['stateless_token_ids' => [$tokenId]],
        ], prepend: true);
    }

    private function appendSecurityConfig(
        ContainerConfigurator $configurator,
        ContainerBuilder $container,
        string $firewall,
        bool $passkeys,
        bool $badge,
    ): void {
        $defaults = [
            'user_checker' => UserChecker::class,
            'form_login' => [
                'check_path' => 'user-login-check',
                'login_path' => 'user-login',
                'success_handler' => LoginSuccessHandler::class,
                'enable_csrf' => true,
            ],
            'logout' => ['path' => 'user-logout', 'target' => 'user-login'],
        ];

        $configured = null;
        foreach ($container->getExtensionConfig('security') as $config) {
            $firewalls = $config['firewalls'] ?? [];
            if (!array_key_exists($firewall, $firewalls)) {
                continue;
            }

            $options = array_intersect_key($firewalls[$firewall] ?? [], $defaults + [
                'custom_authenticators' => true,
                'entry_point' => true,
                'security' => true,
                'stateless' => true,
            ]);
            foreach (['form_login', 'logout'] as $name) {
                if (array_key_exists($name, $options) && in_array($options[$name], [null, true], true)) {
                    $options[$name] = [];
                }
            }
            $authenticators = [...(array) ($configured['custom_authenticators'] ?? []), ...(array) ($options['custom_authenticators'] ?? [])];
            $configured = array_replace_recursive($configured ?? [], $options);
            $configured['custom_authenticators'] = $authenticators;
        }

        if ($configured === null) {
            throw new InvalidConfigurationException(sprintf('Define the "%s" firewall in Symfony Security before configuring web authentication in "dv_auth".', $firewall));
        }

        if ($passkeys || $badge) {
            if (($configured['security'] ?? true) === false || ($configured['stateless'] ?? false) === true) {
                throw new InvalidConfigurationException($passkeys
                    ? 'Passkeys require a stateful Symfony Security firewall.'
                    : 'Badge login requires a stateful Symfony Security firewall.');
            }

            $authenticators = array_filter([
                $passkeys ? PasskeyAuthenticator::class : null,
                $badge ? BadgeAuthenticator::class : null,
            ]);
            $missingAuthenticators = array_values(array_diff($authenticators, $configured['custom_authenticators']));
            if ($missingAuthenticators !== []) {
                $defaults['custom_authenticators'] = $missingAuthenticators;
            }
            if (!isset($configured['entry_point']) && ($configured['form_login'] ?? true) !== false) {
                $defaults['entry_point'] = 'form_login';
            }
        }

        if (array_key_exists('user_checker', $configured)) {
            unset($defaults['user_checker']);
        }
        foreach (['form_login', 'logout'] as $name) {
            if (($configured[$name] ?? null) === false) {
                unset($defaults[$name]);
            } elseif (isset($configured[$name]) && is_array($configured[$name])) {
                $defaults[$name] = array_diff_key($defaults[$name], $configured[$name]);
                if ($defaults[$name] === []) {
                    unset($defaults[$name]);
                }
            }
        }

        if ($defaults !== []) {
            // Append to avoid moving the existing firewall ahead of more specific firewalls.
            $configurator->extension('security', ['firewalls' => [$firewall => $defaults]]);
        }
    }

    public function loadExtension(array $config, ContainerConfigurator $configurator, ContainerBuilder $container): void
    {
        $emailEnabled = self::emailBundleRegistered($container);
        if (!$emailEnabled && isset($config['email'])) {
            throw new InvalidConfigurationException('Register DvEmailBundle before configuring "dv_auth.email".');
        }
        if ($emailEnabled && isset($config['success_route']) && !isset($config['email'])) {
            throw new InvalidConfigurationException('Configure "dv_auth.email" for web authentication with DvEmailBundle.');
        }

        $storageRequired = $emailEnabled || isset($config['oauth']) || self::passkeysEnabled($config);
        if (isset($config['success_route']) && self::hasInvalidSharedStorage($config, $storageRequired)) {
            throw new InvalidConfigurationException('Configure "memcached_service" or both "cache_pool" and "lock_factory".');
        }

        $services = $configurator->services();
        if ($emailEnabled) {
            $this->registerEmail($services, $config);
        }
        $services->set(PasswordGenerator::class);
        $services->set(UserChecker::class);

        if (isset($config['success_route'])) {
            $configurator->parameters()->set('dv_auth.firewall', $config['firewall']);
            $this->registerWebAuth($services, $config, $emailEnabled);
        }

        if ($config['user_class'] !== null) {
            $services->set(UserProvider::class)->autowire()->autoconfigure()->args([
                '$repository' => service($config['user_repository']),
                '$userClass' => $config['user_class'],
            ]);
        }

        if ($config['firewall'] !== null) {
            $passkeys = self::passkeysEnabled($config);
            $services->set(ProgrammaticLogin::class)->autowire()->autoconfigure()->args([
                '$userChecker' => service(UserChecker::class),
                '$firewallName' => $config['firewall'],
                '$requestStack' => $passkeys ? service('request_stack') : null,
                '$sessionAuthenticationStrategy' => $passkeys ? service(SessionAuthenticationStrategyInterface::class) : null,
            ]);
        }

        $configurator->parameters()->set('dv_auth.account_deletion', $config['account_deletion']);
        $services->set(AccountDeletion::class)->args([
            $config['account_deletion'],
            $config['account_deletion'] ? service($config['user_repository']) : null,
            $emailEnabled ? service(AuthMailer::class) : null,
        ]);

        if ($config['account_deletion']) {
            $services->set(DeleteDueAccountsCommand::class)->autowire()->autoconfigure();
        }
    }

    private static function emailBundleRegistered(ContainerBuilder $container): bool
    {
        return $container->hasParameter('kernel.bundles')
            && in_array(DvEmailBundle::class, $container->getParameter('kernel.bundles'), true);
    }

    private function registerEmail(ServicesConfigurator $services, array $config): void
    {
        $emailContext = null;
        if (isset($config['email'])) {
            $services->set(EmailContext::class)->args([
                $config['email']['project_name'],
                $config['email']['project_domain'],
                $config['email']['support_email'],
            ]);
            $emailContext = service(EmailContext::class);
        }

        $services->set(AccountEmailFactory::class)->autowire()->autoconfigure()
            ->arg('$emailContext', $emailContext);
        $services->set(AuthMailer::class)->autowire()->autoconfigure();
        $services->set(AccountLinkSigner::class)->args([
            service('property_accessor'),
            '%kernel.secret%',
            $config['activation_lifetime'],
            $config['restore_lifetime'],
        ]);
    }

    private function registerWebAuth(ServicesConfigurator $services, array $config, bool $emailEnabled): void
    {
        $passkeys = self::passkeysEnabled($config);
        $linking = $config['passkey']['allow_linking'] ?? false;
        $passkeyRegistration = $config['passkey']['allow_registration'] ?? false;
        $registrationEnabled = $emailEnabled && ($config['registration']['enabled'] ?? true);
        $badge = isset($config['badge']);
        $routeLoader = $services->set(AuthRouteLoader::class)
            ->args([isset($config['oauth']), $config['account_deletion'], $linking, $passkeyRegistration, $registrationEnabled, $emailEnabled])
            ->tag('routing.route_loader');
        if ($badge) {
            $routeLoader->arg('$badge', true);
        }
        $services->set(AccountService::class)->autowire()->args([
            '$repository' => service($config['user_repository']),
            '$signer' => $emailEnabled ? service(AccountLinkSigner::class) : null,
            '$mailer' => $emailEnabled ? service(AuthMailer::class) : null,
        ]);
        $services->set(AccountForm::class)->autowire()->tag('form.type');
        $services->set(PasswordChangeForm::class)->autowire()->tag('form.type');
        $services->set(AccountController::class)->autowire()
            ->tag('controller.service_arguments')
            ->tag('container.service_subscriber')
            ->args([
                '$successRoute' => $config['success_route'],
                '$accountRoute' => $config['account_route'] ?? 'user-account',
                '$pageMetadata' => service('page_metadata')->nullOnInvalid(),
                '$oauthRepository' => isset($config['oauth']) ? service(UserOAuthRepository::class) : null,
                '$passkeys' => $passkeys ? service(PasskeyService::class) : null,
                '$allowPasskeyLinking' => $linking,
                '$emailEnabled' => $emailEnabled,
            ]);
        $services->set(LoginTarget::class)->args([
            '$firewallName' => $config['firewall'],
        ]);
        $services->set(LoginSuccessHandler::class)->autowire()
            ->arg('$defaultSuccessRoute', $config['success_route']);
        $services->set(OAuthProviders::class)
            ->arg('$locator', isset($config['oauth']) ? service('dv.oauth.service_locator') : null);
        $services->set(LoginController::class)->autowire()
            ->tag('controller.service_arguments')
            ->tag('container.service_subscriber')
            ->args([
                '$successRoute' => $config['success_route'],
                '$pageMetadata' => service('page_metadata')->nullOnInvalid(),
                '$passkeyLogin' => $passkeys,
                '$badgeLogin' => $badge,
                '$registrationEnabled' => $registrationEnabled,
                '$emailEnabled' => $emailEnabled,
            ]);

        if ($config['account_deletion']) {
            $services->set(AccountDeletionController::class)->autowire()
                ->tag('controller.service_arguments')
                ->tag('container.service_subscriber')
                ->arg('$accountRoute', $config['account_route'] ?? 'user-account');
        }

        if ($badge) {
            $services->set(BadgeAuthenticator::class)->autowire()->args([
                '$provider' => service($config['badge']['provider']),
                '$limiter' => service('limiter.badge_login'),
                '$successRoute' => $config['success_route'],
                '$profiler' => service('profiler')->nullOnInvalid(),
            ]);
            $services->set(BadgeController::class)
                ->tag('controller.service_arguments');
        }

        if (!$emailEnabled && !$passkeys && !isset($config['oauth'])) {
            return;
        }

        $lockFactory = $config['lock_factory'];
        if ($config['memcached_service'] !== null) {
            $lockFactory = 'dv_auth.lock_factory';
            $services->set('dv_auth.lock_store', MemcachedStore::class)
                ->args([service($config['memcached_service'])]);
            $services->set($lockFactory, LockFactory::class)
                ->args([service('dv_auth.lock_store')]);
        }

        if ($emailEnabled || $passkeys) {
            $cachePool = $this->registerCachePool($services, $config, $emailEnabled ? 'dv_auth.recovery.cache' : 'dv_auth.limiter_cache');
            $services->set('dv_auth.limiter_storage', CacheStorage::class)
                ->args([service($cachePool)]);
        }

        if ($emailEnabled) {
            $this->registerRecovery($services, $config, $lockFactory);
        }
        if ($registrationEnabled) {
            $this->registerRegistration($services, $config, $lockFactory);
        }
        if ($passkeys) {
            $this->registerPasskeys($services, $config, $lockFactory, $emailEnabled);
        }
        if (isset($config['oauth'])) {
            $this->registerOAuth($services, $config, $lockFactory, $emailEnabled);
        }
    }

    private function registerRecovery(ServicesConfigurator $services, array $config, string $lockFactory): void
    {
        foreach (self::RECOVERY_LIMITS as $name => $defaults) {
            $limit = $config['recovery'][$name] ?? $defaults;
            $id = 'dv_auth.recovery.' . $name;
            $services->set($id, RateLimiterFactory::class)->args([
                [
                    'id' => $id,
                    'policy' => 'fixed_window',
                    'limit' => $limit['limit'],
                    'interval' => $limit['interval'] . ' seconds',
                ],
                service('dv_auth.limiter_storage'),
                service($lockFactory),
            ]);
        }
        $services->set(RecoveryLimiter::class)->args([
            service('dv_auth.recovery.reset_ip'),
            service('dv_auth.recovery.reset_email'),
            service('dv_auth.recovery.resend'),
        ]);
        $services->set(AccountRecovery::class)->autowire()
            ->arg('$repository', service($config['user_repository']));
        $services->set(SignedAccountLinkResponseListener::class)
            ->tag('kernel.event_listener', ['event' => KernelEvents::RESPONSE]);
        $services->set(RecoveryController::class)->autowire()
            ->tag('controller.service_arguments')
            ->tag('container.service_subscriber')
            ->args([
                '$successRoute' => $config['success_route'],
                '$accountRoute' => $config['account_route'] ?? 'user-account',
                '$pageMetadata' => service('page_metadata')->nullOnInvalid(),
            ]);
    }

    private function registerRegistration(ServicesConfigurator $services, array $config, string $lockFactory): void
    {
        $limit = $config['registration'] ?? self::REGISTRATION_LIMIT;
        $services->set('dv_auth.registration.limiter', RateLimiterFactory::class)->args([
            [
                'id' => 'dv_auth.registration',
                'policy' => 'fixed_window',
                'limit' => $limit['limit'],
                'interval' => $limit['interval'] . ' seconds',
            ],
            service('dv_auth.limiter_storage'),
            service($lockFactory),
        ]);
        $services->set(RegistrationService::class)->autowire()
            ->arg('$repository', service($config['user_repository']));
        $services->set(RegistrationForm::class)->autowire()
            ->tag('form.type');

        if (isset($config['turnstile'])) {
            // Keep Siteverify credentials and tokens out of the shared HTTP client's profiler.
            $services->set('dv_auth.turnstile.http_client', HttpClientInterface::class)
                ->factory([HttpClient::class, 'create']);
            $services->set(Turnstile::class)->args([
                service('dv_auth.turnstile.http_client'),
                $config['turnstile']['site_key'],
                $config['turnstile']['secret_key'],
            ]);
        }

        $services->set(RegistrationController::class)->autowire()
            ->tag('controller.service_arguments')
            ->tag('container.service_subscriber')
            ->args([
                '$userClass' => $config['user_class'],
                '$successRoute' => $config['success_route'],
                '$pageMetadata' => service('page_metadata')->nullOnInvalid(),
                '$registrationLimiter' => service('dv_auth.registration.limiter'),
                '$passkeys' => ($config['passkey']['allow_registration'] ?? false) ? service(PasskeyService::class) : null,
                '$allowPasskeyRegistration' => $config['passkey']['allow_registration'] ?? false,
                '$turnstile' => isset($config['turnstile']) ? service(Turnstile::class) : null,
            ]);
    }

    private function registerPasskeys(ServicesConfigurator $services, array $config, string $lockFactory, bool $emailEnabled): void
    {
        $passkey = $config['passkey'];
        $cachePool = $this->registerCachePool($services, $config, 'dv_auth.passkey.challenge_cache');
        $services->set(PasskeyConfiguration::class)->args([
            $passkey['rp_id'],
            $passkey['rp_name'] ?? $config['email']['project_name'] ?? $passkey['rp_id'],
            $passkey['origins'] ?? ['https://' . $passkey['rp_id']],
        ]);
        $services->set(PasskeyChallengeStore::class)->args([
            service($cachePool),
            service($lockFactory),
            service(PasskeyConfiguration::class),
        ]);
        $services->set(UserPasskeyRepository::class)->args([
            service('doctrine'),
            $config['user_class'],
            $passkey['entity_class'],
            service($config['user_repository']),
        ]);
        $services->set(PasskeyService::class)->autowire()->args([
            '$mailer' => $emailEnabled ? service(AuthMailer::class) : null,
            '$oauth' => isset($config['oauth']) ? service(UserOAuthRepository::class) : null,
        ]);

        $services->set('dv_auth.passkey.login_limiter', RateLimiterFactory::class)->args([
            [
                'id' => 'dv_auth.passkey.login.' . $passkey['rp_id'],
                'policy' => 'fixed_window',
                'limit' => 20,
                'interval' => '600 seconds',
            ],
            service('dv_auth.limiter_storage'),
            service($lockFactory),
        ]);
        $services->set(PasskeyAuthenticator::class)->autowire()
            ->arg('$loginLimiter', service('dv_auth.passkey.login_limiter'));
        $services->set(PasskeyController::class)->autowire()
            ->tag('controller.service_arguments')
            ->tag('container.service_subscriber')
            ->args([
                '$loginLimiter' => service('dv_auth.passkey.login_limiter'),
                '$accountRoute' => $config['account_route'] ?? 'user-account',
                '$allowLinking' => $passkey['allow_linking'],
            ]);
    }

    private static function passkeysEnabled(array $config): bool
    {
        return ($config['passkey']['allow_linking'] ?? false) || ($config['passkey']['allow_registration'] ?? false);
    }

    private function registerOAuth(ServicesConfigurator $services, array $config, string $lockFactory, bool $emailEnabled): void
    {
        $oauth = $config['oauth'];
        $allowRegistration = $emailEnabled && $oauth['allow_registration'];
        $cachePool = $this->registerCachePool($services, $config, 'dv_auth.oauth.state_cache', OAuthStateStore::TTL);

        $services->set(OAuthStateStore::class)->args([
            service($cachePool),
            service($lockFactory),
        ]);
        $services->set(OAuthBrowserState::class)->args([
            service(OAuthStateStore::class),
        ]);
        $services->set(OAuthAccountResolver::class)->args([
            service($lockFactory),
        ]);

        $services->set(UserOAuthRepository::class)->args([
            service('doctrine'),
            $config['user_class'],
            $oauth['entity_class'],
            service(OAuthProviders::class),
        ]);
        $services->set(UserOAuthService::class)->autowire()->args([
            '$authMailer' => $emailEnabled ? service(AuthMailer::class) : null,
            '$allowRegistration' => $allowRegistration,
        ]);
        $services->set(OAuthLogin::class)->autowire()->args([
            '$accountStorage' => service(UserOAuthService::class),
            '$allowRegistration' => $allowRegistration,
        ]);
        $services->set(OAuthController::class)->autowire()
            ->tag('controller.service_arguments')
            ->tag('container.service_subscriber')
            ->args([
                '$accountStorage' => service(UserOAuthService::class),
                '$continuation' => $oauth['continuation'] === null ? null : service($oauth['continuation']),
                '$userRepository' => service($config['user_repository']),
                '$successRoute' => $config['success_route'],
                '$accountRoute' => $config['account_route'] ?? 'user-account',
            ]);
    }

    private static function hasInvalidSharedStorage(array $config, bool $required): bool
    {
        if ($config['memcached_service'] !== null) {
            return isset($config['cache_pool']) || isset($config['lock_factory']);
        }
        if (!$required && $config['cache_pool'] === null && $config['lock_factory'] === null) {
            return false;
        }

        return !isset($config['cache_pool'], $config['lock_factory']);
    }

    private function registerCachePool(
        ServicesConfigurator $services,
        array $config,
        string $cachePool,
        ?int $defaultLifetime = null,
    ): string {
        if ($config['memcached_service'] === null) {
            return $config['cache_pool'];
        }

        $cacheOptions = ['provider' => $config['memcached_service']];
        if ($defaultLifetime !== null) {
            $cacheOptions['default_lifetime'] = $defaultLifetime;
        }

        $services->set($cachePool)
            ->parent('cache.adapter.memcached')
            ->tag('cache.pool', $cacheOptions);

        return $cachePool;
    }

    public function process(ContainerBuilder $container): void
    {
        if ($container->hasParameter('dv_auth.firewall') && $container->hasDefinition(LoginController::class)) {
            $firewall = $container->getParameter('dv_auth.firewall');
            $container->getDefinition(LoginController::class)
                ->setArgument('$rememberMe', $container->has('security.authenticator.remember_me_handler.' . $firewall));
        }

        if (self::emailBundleRegistered($container)) {
            // Local email templates take precedence over the bundled defaults.
            $container->getDefinition('twig.loader.native_filesystem')
                ->addMethodCall('addPath', [$this->getPath() . '/templates']);
        }
    }
}
