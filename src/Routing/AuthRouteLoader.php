<?php

namespace Druidvav\AuthBundle\Routing;

use Druidvav\AuthBundle\Controller\LoginController;
use Druidvav\AuthBundle\Controller\OAuthController;
use Druidvav\AuthBundle\Controller\RecoveryController;
use Symfony\Component\Config\Loader\Loader;
use Symfony\Component\Routing\RouteCollection;

final readonly class AuthRouteLoader
{
    public function __construct(
        private bool $oauth,
    ) {
    }

    public function __invoke(Loader $loader): RouteCollection
    {
        $routes = $loader->import(LoginController::class, 'attribute');
        $routes->addCollection($loader->import(RecoveryController::class, 'attribute'));
        if ($this->oauth) {
            $routes->addCollection($loader->import(OAuthController::class, 'attribute'));
        }

        return $routes;
    }
}
