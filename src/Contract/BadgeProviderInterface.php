<?php

namespace Druidvav\AuthBundle\Contract;

use SensitiveParameter;
use Symfony\Component\Security\Core\User\UserInterface;

interface BadgeProviderInterface
{
    /**
     * Return the user when the project accepts this badge, or null when it rejects it.
     */
    public function findUserByBadge(#[SensitiveParameter] string $badge): ?UserInterface;
}
