<?php

namespace Druidvav\AuthBundle\Tests;

use Druidvav\AuthBundle\Command\DeleteDueAccountsCommand;
use Druidvav\AuthBundle\Deletion\AccountDeletion;
use Druidvav\AuthBundle\DvAuthBundle;
use Druidvav\AuthBundle\Email\AccountEmailFactory;
use Druidvav\AuthBundle\Email\AuthMailer;
use Druidvav\AuthBundle\Email\EmailContext;
use Druidvav\AuthBundle\Security\ProgrammaticLogin;
use Druidvav\AuthBundle\Security\UserChecker;
use Druidvav\AuthBundle\Security\UserProvider;
use Symfony\Component\Config\Definition\Exception\InvalidConfigurationException;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Reference;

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
    ['email' => []],
    ['email' => null],
    ['email' => array_replace($emailConfig, ['project_name' => '  '])],
] as $invalid) {
    expectException(InvalidConfigurationException::class, fn () => loadConfig($invalid), 'Invalid configuration was accepted.');
}

echo "Auth configuration checks passed.\n";
