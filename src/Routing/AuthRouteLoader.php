<?php

namespace Druidvav\AuthBundle\Routing;

use Druidvav\AuthBundle\Controller\AccountController;
use Druidvav\AuthBundle\Controller\AccountDeletionController;
use Druidvav\AuthBundle\Controller\LoginController;
use Druidvav\AuthBundle\Controller\OAuthController;
use Druidvav\AuthBundle\Controller\RecoveryController;
use Druidvav\AuthBundle\Controller\RegistrationController;
use Symfony\Component\Config\Loader\Loader;
use Symfony\Component\Routing\RouteCollection;

final readonly class AuthRouteLoader
{
    public function __construct(
        private bool $oauth,
        private bool $accountDeletion,
    ) {
    }

    public function __invoke(Loader $loader): RouteCollection
    {
        $routes = $loader->import(LoginController::class, 'attribute');
        $routes->addCollection($loader->import(RecoveryController::class, 'attribute'));
        $routes->addCollection($loader->import(RegistrationController::class, 'attribute'));
        $routes->addCollection($loader->import(AccountController::class, 'attribute'));
        if ($this->oauth) {
            $routes->addCollection($loader->import(OAuthController::class, 'attribute'));
        }
        if ($this->accountDeletion) {
            $routes->addCollection($loader->import(AccountDeletionController::class, 'attribute'));
        }

        return $routes;
    }
}
