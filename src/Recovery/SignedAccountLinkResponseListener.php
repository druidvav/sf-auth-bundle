<?php

namespace Druidvav\AuthBundle\Recovery;

use Symfony\Component\HttpKernel\Event\ResponseEvent;

final class SignedAccountLinkResponseListener
{
    public function __invoke(ResponseEvent $event): void
    {
        if (!$event->getRequest()->attributes->getBoolean('_dv_auth_signed_link')) {
            return;
        }

        $headers = $event->getResponse()->headers;
        $headers->addCacheControlDirective('no-store');
        $headers->set('Referrer-Policy', 'no-referrer');
    }
}
