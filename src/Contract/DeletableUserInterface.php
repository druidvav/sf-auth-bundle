<?php

namespace Druidvav\AuthBundle\Contract;

use DateTime;

interface DeletableUserInterface extends AuthUserInterface
{
    public function getAwaitsDeletionAt(): ?DateTime;

    public function setAwaitsDeletionAt(?DateTime $awaitsDeletionAt): self;
}
