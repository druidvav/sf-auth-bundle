<?php

namespace Druidvav\AuthBundle\Tests;

use Druidvav\AuthBundle\Contract\AuthUserInterface;
use Druidvav\AuthBundle\Routing\AuthRouteLoader;
use RuntimeException;
use Symfony\Bundle\FrameworkBundle\Routing\AttributeRouteControllerLoader;
use Symfony\Component\Config\FileLocator;
use Symfony\Component\Config\Loader\LoaderResolver;
use Symfony\Component\DependencyInjection\Container;
use Symfony\Component\Routing\Loader\ContainerLoader;
use Symfony\Component\Routing\Loader\PhpFileLoader;
use Symfony\Component\Routing\RouteCollection;

require $argv[1] ?? dirname(__DIR__) . '/vendor/autoload.php';

spl_autoload_register(static function (string $class): void {
    $prefix = 'Druidvav\\AuthBundle\\';
    if (!str_starts_with($class, $prefix)) {
        return;
    }

    $path = dirname(__DIR__) . '/src/' . str_replace('\\', '/', substr($class, strlen($prefix))) . '.php';
    if (is_file($path)) {
        require $path;
    }
}, prepend: true);

class TestUser implements AuthUserInterface
{
    public ?int $id = 15;
    public string $email = 'account@example.com';
    public bool $emailConfirmed = false;
    public ?string $password = 'stored-password-hash';
    public bool $loginAllowed = true;

    public function getId(): ?int
    {
        return $this->id;
    }

    public function getEmail(): string
    {
        return $this->email;
    }

    public function getLocale(): string
    {
        return 'en';
    }

    public function getPassword(): ?string
    {
        return $this->password;
    }

    public function isEmailConfirmed(): bool
    {
        return $this->emailConfirmed;
    }

    public function isLoginAllowed(): bool
    {
        return $this->loginAllowed;
    }

    public function setEmail(string $email): self
    {
        $this->email = $email;

        return $this;
    }

    public function setEmailConfirmed(bool $confirmed): self
    {
        $this->emailConfirmed = $confirmed;

        return $this;
    }

    public function setPassword(string $password): self
    {
        $this->password = $password;

        return $this;
    }

    public function getUserIdentifier(): string
    {
        return $this->email;
    }

    public function getRoles(): array
    {
        return ['ROLE_USER'];
    }

    public function eraseCredentials(): void {}
}

function check(bool $condition, string $message): void
{
    if (!$condition) {
        throw new RuntimeException($message);
    }
}

function expectException(string $exception, callable $action, string $message): void
{
    try {
        $action();
    } catch (\Throwable $error) {
        if ($error instanceof $exception) {
            return;
        }

        throw new RuntimeException($message, previous: $error);
    }

    throw new RuntimeException($message);
}

function loadAuthRoutes(
    bool $oauth = false,
    bool $accountDeletion = false,
    bool $passkeyLinking = false,
    bool $registrationEnabled = true,
    bool $emailEnabled = true,
    bool $badge = false,
): RouteCollection {
    $container = new Container();
    $container->set(AuthRouteLoader::class, new AuthRouteLoader(
        $oauth,
        $accountDeletion,
        $passkeyLinking,
        registrationEnabled: $registrationEnabled,
        emailEnabled: $emailEnabled,
        badge: $badge,
    ));
    $loader = new PhpFileLoader(new FileLocator(dirname(__DIR__) . '/config'));
    new LoaderResolver([$loader, new ContainerLoader($container), new AttributeRouteControllerLoader()]);

    return $loader->load('routes.php');
}
