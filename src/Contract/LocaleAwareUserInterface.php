<?php

namespace Druidvav\AuthBundle\Contract;

interface LocaleAwareUserInterface
{
    public function setLocale(string $locale): self;
}
