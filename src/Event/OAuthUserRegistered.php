<?php

namespace Druidvav\AuthBundle\Event;

use Druidvav\AuthBundle\Contract\OAuthUserInterface;

final readonly class OAuthUserRegistered
{
    public function __construct(public OAuthUserInterface $user)
    {
    }
}
