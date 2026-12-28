<?php

use Druidvav\AuthBundle\Routing\AuthRouteLoader;
use Symfony\Component\Routing\Loader\Configurator\RoutingConfigurator;

return static function (RoutingConfigurator $routes): void {
    $routes->import(AuthRouteLoader::class, 'service');
};
