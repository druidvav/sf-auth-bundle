<?php

namespace Druidvav\AuthBundle\Contract;

use Druidvav\DvEmailBundle\UserInterface as EmailUserInterface;
use Symfony\Component\Security\Core\User\PasswordAuthenticatedUserInterface;
use Symfony\Component\Security\Core\User\UserInterface;

interface AuthUserInterface extends UserInterface, PasswordAuthenticatedUserInterface, EmailUserInterface
{
    public function getId(): ?int;

    public function getEmail(): string;

    public function getLocale(): string;

    public function isEmailConfirmed(): bool;

    public function isLoginAllowed(): bool;

    public function setEmail(string $email): self;

    public function setEmailConfirmed(bool $confirmed): self;

    public function setPassword(string $password): self;
}
