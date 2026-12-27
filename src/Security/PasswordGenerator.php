<?php

namespace Druidvav\AuthBundle\Security;

final class PasswordGenerator
{
    public function generate(): string
    {
        return bin2hex(random_bytes(8));
    }
}
