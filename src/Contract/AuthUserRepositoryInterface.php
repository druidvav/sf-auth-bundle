<?php

namespace Druidvav\AuthBundle\Contract;

interface AuthUserRepositoryInterface
{
    public function findById(int $id): ?AuthUserInterface;

    public function findByEmail(string $email): ?AuthUserInterface;
}
