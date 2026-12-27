<?php

namespace Druidvav\AuthBundle\Email;

final readonly class EmailContext
{
    public function __construct(
        public string $projectName,
        public string $projectDomain,
        public string $supportEmail,
    ) {}
}
