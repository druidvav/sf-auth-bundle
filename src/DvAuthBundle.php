<?php

namespace Druidvav\AuthBundle;

use Druidvav\AuthBundle\Command\DeleteDueAccountsCommand;
use Druidvav\AuthBundle\Controller\OAuthController;
use Druidvav\AuthBundle\Deletion\AccountDeletion;
use Druidvav\AuthBundle\Email\AccountEmailFactory;
use Druidvav\AuthBundle\Email\AccountLinkSigner;
use Druidvav\AuthBundle\Email\AuthMailer;
use Druidvav\AuthBundle\Email\EmailContext;
use Druidvav\AuthBundle\OAuth\OAuthAccountResolver;
use Druidvav\AuthBundle\OAuth\OAuthBrowserState;
use Druidvav\AuthBundle\OAuth\OAuthLogin;
use Druidvav\AuthBundle\OAuth\OAuthStateStore;
use Druidvav\AuthBundle\OAuth\UserOAuthService;
use Druidvav\AuthBundle\Repository\UserOAuthRepository;
use Druidvav\AuthBundle\Security\PasswordGenerator;
use Druidvav\AuthBundle\Security\ProgrammaticLogin;
use Druidvav\AuthBundle\Security\UserChecker;
use Druidvav\AuthBundle\Security\UserProvider;
use Symfony\Component\Config\Definition\Configurator\DefinitionConfigurator;
use Symfony\Component\DependencyInjection\Compiler\CompilerPassInterface;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Loader\Configurator\ContainerConfigurator;
use Symfony\Component\DependencyInjection\Loader\Configurator\ServicesConfigurator;
use Symfony\Component\HttpKernel\Bundle\AbstractBundle;
use Symfony\Component\Lock\LockFactory;
use Symfony\Component\Lock\Store\MemcachedStore;

use function Symfony\Component\DependencyInjection\Loader\Configurator\service;

final class DvAuthBundle extends AbstractBundle implements CompilerPassInterface
{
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
            ->ifTrue(static fn (array $config): bool => isset($config['oauth']['entity_class'])
                && ($config['user_repository'] === null || $config['firewall'] === null))
            ->thenInvalid('Configure "user_class", "user_repository" and "firewall" to enable the OAuth controller.');
        $root->validate()
            ->ifTrue(static fn (array $config): bool => ($config['oauth']['allow_registration'] ?? false) && !isset($config['email']))
            ->thenInvalid('Configure "email" to enable OAuth registration.');

        $children = $root->children();
        $children->stringNode('user_class')
            ->info('Account user class.')
            ->cannotBeEmpty()
            ->defaultNull();
        $children->stringNode('user_repository')
            ->info('Account user repository service ID.')
            ->cannotBeEmpty()
            ->defaultNull();
        $children->stringNode('firewall')
            ->info('Firewall name for programmatic login.')
            ->cannotBeEmpty()
            ->defaultNull();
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

        $oauth = $children->arrayNode('oauth');
        $oauth->validate()
            ->ifTrue(static fn (array $config): bool => $config['memcached_service'] === null
                ? ($config['cache_pool'] === null || $config['lock_factory'] === null)
                : ($config['cache_pool'] !== null || $config['lock_factory'] !== null))
            ->thenInvalid('Configure "memcached_service" or both "cache_pool" and "lock_factory".');
        $oauth->validate()
            ->ifTrue(static fn (array $config): bool => ($config['entity_class'] === null) !== ($config['success_route'] === null)
                || ($config['entity_class'] === null && ($config['continuation'] !== null || $config['allow_registration'])))
            ->thenInvalid('Configure "entity_class" and "success_route" together. "continuation" and "allow_registration" require the OAuth controller.');

        $oauthChildren = $oauth->children();
        $oauthChildren->booleanNode('allow_registration')
            ->info('Allow account creation through OAuth.')
            ->defaultFalse();
        foreach ([
            'memcached_service' => 'Memcached service ID shared by the OAuth cache and locks.',
            'cache_pool' => 'Cache pool service ID for one-time OAuth state.',
            'lock_factory' => 'Lock factory service ID for OAuth state and account resolution.',
            'entity_class' => 'Doctrine entity class for OAuth account links.',
            'continuation' => 'Optional OAuth login continuation service ID.',
            'success_route' => 'App route for a successful OAuth login.',
        ] as $name => $description) {
            $oauthChildren->stringNode($name)
                ->info($description)
                ->beforeNormalization()->ifString()->then(trim(...))->end()
                ->cannotBeEmpty()
                ->defaultNull();
        }
        foreach (['login_route' => 'user-login', 'account_route' => 'user-account'] as $name => $default) {
            $oauthChildren->stringNode($name)
                ->beforeNormalization()->ifString()->then(trim(...))->end()
                ->cannotBeEmpty()
                ->defaultValue($default);
        }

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

    public function loadExtension(array $config, ContainerConfigurator $configurator, ContainerBuilder $container): void
    {
        $services = $configurator->services();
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
        $services->set(PasswordGenerator::class);
        $services->set(UserChecker::class);
        $services->set(AccountLinkSigner::class)->args([
            service('property_accessor'),
            '%kernel.secret%',
            $config['activation_lifetime'],
            $config['restore_lifetime'],
        ]);

        if (isset($config['oauth'])) {
            $this->registerOAuth($services, $config);
        }

        if ($config['user_class'] !== null) {
            $services->set(UserProvider::class)->autowire()->autoconfigure()->args([
                '$repository' => service($config['user_repository']),
                '$userClass' => $config['user_class'],
            ]);
        }

        if ($config['firewall'] !== null) {
            $services->set(ProgrammaticLogin::class)->autowire()->autoconfigure()->args([
                '$userChecker' => service(UserChecker::class),
                '$firewallName' => $config['firewall'],
            ]);
        }

        $configurator->parameters()->set('dv_auth.account_deletion', $config['account_deletion']);
        $services->set(AccountDeletion::class)->args([
            $config['account_deletion'],
            $config['account_deletion'] ? service($config['user_repository']) : null,
            service(AuthMailer::class),
        ]);

        if ($config['account_deletion']) {
            $services->set(DeleteDueAccountsCommand::class)->autowire()->autoconfigure();
        }
    }

    private function registerOAuth(ServicesConfigurator $services, array $config): void
    {
        $oauth = $config['oauth'];
        $cachePool = $oauth['cache_pool'];
        if ($oauth['memcached_service'] !== null) {
            $cachePool = 'dv_auth.oauth.state_cache';
            $services->set($cachePool)
                ->parent('cache.adapter.memcached')
                ->tag('cache.pool', [
                    'provider' => $oauth['memcached_service'],
                    'default_lifetime' => OAuthStateStore::TTL,
                ]);
            $services->set('dv_auth.oauth.lock_store', MemcachedStore::class)
                ->args([service($oauth['memcached_service'])]);
            $services->set('dv_auth.oauth.lock_factory', LockFactory::class)
                ->args([service('dv_auth.oauth.lock_store')]);
        } else {
            $services->alias('dv_auth.oauth.lock_factory', $oauth['lock_factory']);
        }

        $services->set(OAuthStateStore::class)->args([
            service($cachePool),
            service('dv_auth.oauth.lock_factory'),
        ]);
        $services->set(OAuthBrowserState::class)->args([
            service(OAuthStateStore::class),
        ]);
        $services->set(OAuthAccountResolver::class)->args([
            service('dv_auth.oauth.lock_factory'),
        ]);

        if ($oauth['entity_class'] !== null) {
            $services->set(UserOAuthRepository::class)->args([
                service('doctrine'),
                $config['user_class'],
                $oauth['entity_class'],
            ]);
            $services->set(UserOAuthService::class)->autowire()
                ->arg('$allowRegistration', $oauth['allow_registration']);
            $services->set(OAuthLogin::class)->autowire()->args([
                '$accountStorage' => service(UserOAuthService::class),
                '$allowRegistration' => $oauth['allow_registration'],
            ]);
            $services->set(OAuthController::class)->autowire()
                ->tag('controller.service_arguments')
                ->tag('container.service_subscriber')
                ->args([
                    '$accountStorage' => service(UserOAuthService::class),
                    '$continuation' => $oauth['continuation'] === null ? null : service($oauth['continuation']),
                    '$userRepository' => service($config['user_repository']),
                    '$firewallName' => $config['firewall'],
                    '$successRoute' => $oauth['success_route'],
                    '$loginRoute' => $oauth['login_route'],
                    '$accountRoute' => $oauth['account_route'],
                ]);
        }
    }

    public function process(ContainerBuilder $container): void
    {
        // Local email templates take precedence over the bundled defaults.
        $container->getDefinition('twig.loader.native_filesystem')
            ->addMethodCall('addPath', [$this->getPath() . '/templates']);
    }
}
