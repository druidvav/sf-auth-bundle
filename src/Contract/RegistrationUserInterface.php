<?php

namespace Druidvav\AuthBundle\Contract;

interface RegistrationUserInterface extends AuthUserInterface
{
    public function getFullName(): string;

    public function setFullName(string $fullName): self;
}
