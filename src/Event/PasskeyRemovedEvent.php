<?php

namespace Druidvav\AuthBundle\Event;

use Druidvav\AuthBundle\Contract\AuthUserInterface;

final readonly class PasskeyRemovedEvent
{
    public function __construct(public AuthUserInterface $user, public string $name) {}
}
