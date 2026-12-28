<?php

namespace Druidvav\AuthBundle\Controller;

use Druidvav\AuthBundle\Security\BadgeAuthenticator;
use LogicException;
use Symfony\Component\HttpFoundation\RedirectResponse;
use Symfony\Component\Routing\Attribute\Route;

final class BadgeController
{
    #[Route(path: '/login/badge', name: BadgeAuthenticator::ROUTE, methods: ['POST'])]
    public function login(): RedirectResponse
    {
        throw new LogicException('Intercepted by firewall.');
    }
}
