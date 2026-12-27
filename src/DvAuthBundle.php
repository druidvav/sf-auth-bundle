<?php

namespace Druidvav\AuthBundle;

use Druidvav\AuthBundle\Email\AccountEmailFactory;
use Druidvav\AuthBundle\Email\AccountLinkSigner;
use Druidvav\AuthBundle\Email\AuthMailer;
use Druidvav\AuthBundle\Security\PasswordGenerator;
use Druidvav\AuthBundle\Security\UserChecker;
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
        $children = $definition->rootNode()->children();
        $children->integerNode('activation_lifetime')
            ->info('Email confirmation link lifetime in seconds.')
            ->min(1)
            ->defaultValue(AccountLinkSigner::DEFAULT_ACTIVATION_LIFETIME);
        $children->integerNode('restore_lifetime')
            ->info('Password reset link lifetime in seconds.')
            ->min(1)
            ->defaultValue(AccountLinkSigner::DEFAULT_RESTORE_LIFETIME);
    }

    public function loadExtension(array $config, ContainerConfigurator $configurator, ContainerBuilder $container): void
    {
        $services = $configurator->services();
        $services->set(AccountEmailFactory::class)->autowire()->autoconfigure();
        $services->set(AuthMailer::class)->autowire()->autoconfigure();
        $services->set(PasswordGenerator::class);
        $services->set(UserChecker::class);
        $services->set(AccountLinkSigner::class)->args([
            service('property_accessor'),
            '%kernel.secret%',
            $config['activation_lifetime'],
            $config['restore_lifetime'],
        ]);
    }

    public function process(ContainerBuilder $container): void
    {
        // Local email templates take precedence over the bundled defaults.
        $container->getDefinition('twig.loader.native_filesystem')
            ->addMethodCall('addPath', [$this->getPath() . '/templates']);
    }
}
