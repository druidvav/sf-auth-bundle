<?php

namespace Druidvav\AuthBundle\Recovery;

final readonly class AccountRecoveryState
{
    public function __construct(
        public string $email,
        public ?string $password,
        public bool $emailConfirmed,
        public bool $loginAllowed,
    ) {}
}
