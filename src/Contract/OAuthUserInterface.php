<?php

namespace Druidvav\AuthBundle\Contract;

interface OAuthUserInterface extends AuthUserInterface
{
    public function setLocale(string $locale): self;

    public function getFullName(): string;

    public function setFullName(string $fullName): self;
}
