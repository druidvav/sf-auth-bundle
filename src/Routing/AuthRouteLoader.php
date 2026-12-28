<?php

namespace Druidvav\AuthBundle\Routing;

use Druidvav\AuthBundle\Controller\AccountController;
use Druidvav\AuthBundle\Controller\AccountDeletionController;
use Druidvav\AuthBundle\Controller\BadgeController;
use Druidvav\AuthBundle\Controller\LoginController;
use Druidvav\AuthBundle\Controller\OAuthController;
use Druidvav\AuthBundle\Controller\PasskeyController;
use Druidvav\AuthBundle\Controller\RecoveryController;
use Druidvav\AuthBundle\Controller\RegistrationController;
use Symfony\Component\Config\Loader\Loader;
use Symfony\Component\Routing\RouteCollection;

final readonly class AuthRouteLoader
{
    public function __construct(
        private bool $oauth,
        private bool $accountDeletion,
        private bool $passkeyLinking = false,
        private bool $passkeyRegistration = false,
        private bool $registrationEnabled = true,
        private bool $emailEnabled = true,
        private bool $badge = false,
    ) {
    }

    public function __invoke(Loader $loader): RouteCollection
    {
        $routes = $loader->import(LoginController::class, 'attribute');
        if ($this->badge) {
            $routes->addCollection($loader->import(BadgeController::class, 'attribute'));
        }
        if ($this->emailEnabled) {
            $routes->addCollection($loader->import(RecoveryController::class, 'attribute'));
        }
        if ($this->emailEnabled && $this->registrationEnabled) {
            $registration = $loader->import(RegistrationController::class, 'attribute');
            if (!$this->passkeyRegistration) {
                $registration->remove([
                    'dv_auth_passkey_registration',
                    'dv_auth_passkey_registration_options',
                    'dv_auth_passkey_registration_complete',
                ]);
            }
            $routes->addCollection($registration);
        }
        $account = $loader->import(AccountController::class, 'attribute');
        if (!$this->emailEnabled) {
            $account->remove('user-account-confirm-email');
        }
        $routes->addCollection($account);
        if ($this->oauth) {
            $routes->addCollection($loader->import(OAuthController::class, 'attribute'));
        }
        if ($this->accountDeletion) {
            $routes->addCollection($loader->import(AccountDeletionController::class, 'attribute'));
        }

        if ($this->passkeyLinking || $this->passkeyRegistration) {
            $passkeys = $loader->import(PasskeyController::class, 'attribute');
            if (!$this->passkeyLinking) {
                $passkeys->remove(['dv_auth_passkey_link_options', 'dv_auth_passkey_link_complete']);
            }
            $routes->addCollection($passkeys);
        }

        return $routes;
    }
}
