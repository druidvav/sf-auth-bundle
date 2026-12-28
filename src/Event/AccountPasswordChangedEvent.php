<?php

namespace Druidvav\AuthBundle\Event;

use Druidvav\AuthBundle\Contract\RegistrationUserInterface;

final readonly class AccountPasswordChangedEvent
{
    public function __construct(public RegistrationUserInterface $user) {}
}
