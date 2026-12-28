<?php

namespace Druidvav\AuthBundle\OAuth;

use Symfony\Component\HttpFoundation\Cookie;

final readonly class OAuthChallenge
{
    public function __construct(
        public string $state,
        #[\SensitiveParameter] public Cookie $cookie,
    ) {}
}
