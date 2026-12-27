<?php

namespace Druidvav\AuthBundle\Email;

use DateTimeImmutable;

final readonly class SignedAccountLink
{
    public function __construct(
        public string $token,
        public DateTimeImmutable $expirationTime,
    ) {}

    public static function preview(): self
    {
        return new self('preview', new DateTimeImmutable('@0'));
    }
}
