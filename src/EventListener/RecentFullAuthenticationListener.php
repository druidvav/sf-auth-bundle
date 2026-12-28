<?php

namespace Druidvav\AuthBundle\EventListener;

use Druidvav\AuthBundle\Security\PasskeyAuthenticator;
use Druidvav\AuthBundle\Security\RecentFullAuthentication;
use Symfony\Component\Security\Http\Authenticator\FormLoginAuthenticator;
use Symfony\Component\Security\Http\Event\LoginSuccessEvent;

final readonly class RecentFullAuthenticationListener
{
    public function __construct(private RecentFullAuthentication $recentAuthentication)
    {
    }

    public function __invoke(LoginSuccessEvent $event): void
    {
        $authenticator = $event->getAuthenticator();
        if ($authenticator instanceof FormLoginAuthenticator || $authenticator instanceof PasskeyAuthenticator) {
            $this->recentAuthentication->record($event->getAuthenticatedToken());
        }
    }
}
