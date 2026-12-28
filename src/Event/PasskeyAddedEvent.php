<?php

namespace Druidvav\AuthBundle\Event;

use Druidvav\AuthBundle\Contract\AuthUserInterface;

final readonly class PasskeyAddedEvent
{
    public function __construct(public AuthUserInterface $user, public string $name) {}
}
