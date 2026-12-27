<?php

namespace Druidvav\AuthBundle;

use Druidvav\AuthBundle\Command\DeleteDueAccountsCommand;
use Druidvav\AuthBundle\Deletion\AccountDeletion;
use Druidvav\AuthBundle\Email\AccountEmailFactory;
use Druidvav\AuthBundle\Email\AccountLinkSigner;
use Druidvav\AuthBundle\Email\AuthMailer;
use Druidvav\AuthBundle\Email\EmailContext;
use Druidvav\AuthBundle\Security\PasswordGenerator;
use Druidvav\AuthBundle\Security\ProgrammaticLogin;
use Druidvav\AuthBundle\Security\UserChecker;
use Druidvav\AuthBundle\Security\UserProvider;
use Symfony\Component\Config\Definition\Configurator\DefinitionConfigurator;
use Symfony\Component\DependencyInjection\Compiler\CompilerPassInterface;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Loader\Configurator\ContainerConfigurator;
use Symfony\Component\HttpKernel\Bundle\AbstractBundle;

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

    public function process(ContainerBuilder $container): void
    {
        // Local email templates take precedence over the bundled defaults.
        $container->getDefinition('twig.loader.native_filesystem')
            ->addMethodCall('addPath', [$this->getPath() . '/templates']);
    }
}
