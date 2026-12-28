<?php

namespace Druidvav\AuthBundle\OAuth;

use Psr\Container\ContainerInterface;

final readonly class OAuthProviders
{
    public function __construct(private ?ContainerInterface $locator = null)
    {
    }

    /** @return list<string> */
    public function names(): array
    {
        $providers = [];
        foreach (['google', 'apple'] as $provider) {
            if ($this->locator?->has($provider)) {
                $providers[] = $provider;
            }
        }

        return $providers;
    }
}
