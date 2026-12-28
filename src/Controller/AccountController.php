<?php

namespace Druidvav\AuthBundle\Controller;

use Druidvav\AuthBundle\Account\AccountService;
use Druidvav\AuthBundle\Account\EmailAlreadyUsedException;
use Druidvav\AuthBundle\Account\EmailChangeDeliveryException;
use Druidvav\AuthBundle\Contract\DeletableUserInterface;
use Druidvav\AuthBundle\Contract\OAuthUserInterface;
use Druidvav\AuthBundle\Contract\RegistrationUserInterface;
use Druidvav\AuthBundle\Deletion\AccountDeletion;
use Druidvav\AuthBundle\Form\AccountForm;
use Druidvav\AuthBundle\Form\PasswordChangeForm;
use Druidvav\AuthBundle\OAuth\OAuthProviders;
use Druidvav\AuthBundle\Passkey\PasskeyService;
use Druidvav\AuthBundle\Repository\UserOAuthRepository;
use Druidvav\PageMetadataBundle\PageMetadata;
use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\Form\FormError;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Exception\AccessDeniedHttpException;
use Symfony\Component\HttpKernel\Exception\BadRequestHttpException;
use Symfony\Component\Routing\Attribute\Route;
use Symfony\Component\Security\Core\Exception\AccessDeniedException;
use Symfony\Component\Security\Core\Exception\BadCredentialsException;
use Symfony\Component\Security\Http\Attribute\IsGranted;
use Symfony\Contracts\Translation\TranslatorInterface;

final class AccountController extends AbstractController
{
    public function __construct(
        private readonly AccountService $accountService,
        private readonly TranslatorInterface $translator,
        private readonly OAuthProviders $oauthProviders,
        private readonly AccountDeletion $accountDeletion,
        private readonly string $successRoute,
        private readonly string $accountRoute = 'user-account',
        private readonly ?PageMetadata $pageMetadata = null,
        private readonly ?UserOAuthRepository $oauthRepository = null,
        private readonly ?PasskeyService $passkeys = null,
        private readonly bool $allowPasskeyLinking = false,
        private readonly bool $emailEnabled = true,
    ) {
    }

    #[Route(path: '/account', name: 'user-account', methods: ['GET', 'POST'])]
    #[IsGranted('IS_AUTHENTICATED_REMEMBERED')]
    public function account(Request $request): Response
    {
        $user = $this->getUser();
        if (!$user instanceof RegistrationUserInterface || $user->getId() === null) {
            throw $this->createAccessDeniedException();
        }

        $hasPassword = $user->getPassword() !== null;
        $fullyAuthenticated = $this->isGranted('IS_AUTHENTICATED_FULLY');
        $accountForm = $this->createForm(AccountForm::class, $user, [
            'has_password' => $hasPassword,
            'email_enabled' => $this->emailEnabled,
        ]);
        if ($this->emailEnabled) {
            $accountForm->get('email')->setData($user->getEmail());
        }
        $passwordForm = $this->createForm(PasswordChangeForm::class);

        if ($request->isMethod('POST')) {
            $submittedForms = $request->request->all() + $request->files->all();
            if (array_key_exists($accountForm->getName(), $submittedForms)
                && array_key_exists($passwordForm->getName(), $submittedForms)) {
                throw new BadRequestHttpException('Submit only one account form at a time.');
            }
        }

        $accountForm->handleRequest($request);
        if ($accountForm->isSubmitted() && $accountForm->isValid()) {
            $email = $this->emailEnabled ? $accountForm->get('email')->getData() : $user->getEmail();
            $currentPassword = $this->emailEnabled && $hasPassword ? $accountForm->get('checkPassword')->getData() ?? '' : '';

            try {
                $emailRequested = $this->accountService->update($user, $email, $currentPassword, $fullyAuthenticated);
                $message = $emailRequested ? 'page_account.message_email_change_requested' : 'page_account.message_settings_saved';
                $this->addFlash('success', $this->translator->trans($message, ['%email%' => $email], 'auth'));

                return $this->redirectToRoute($this->accountRoute);
            } catch (EmailChangeDeliveryException) {
                $this->addFlash('error', $this->translator->trans('page_account.error_email_not_sent', [], 'auth'));

                return $this->redirectToRoute($this->accountRoute);
            } catch (EmailAlreadyUsedException) {
                $emailField = $accountForm->has('email') ? $accountForm->get('email') : $accountForm;
                $emailField->addError(new FormError(
                    $this->translator->trans('page_register.error_email_already_registered', [], 'auth'),
                ));
            } catch (BadCredentialsException) {
                $passwordField = $accountForm->has('checkPassword') ? $accountForm->get('checkPassword') : $accountForm;
                $passwordField->addError(new FormError(
                    $this->translator->trans('page_account.error_current_password', [], 'auth'),
                ));
            } catch (AccessDeniedException) {
                $message = $this->emailEnabled && $user->isLoginAllowed() && !$hasPassword && !$fullyAuthenticated
                    ? 'page_account.sign_in_to_change_email'
                    : 'page_account.error_blocked';
                $accountForm->addError(new FormError(
                    $this->translator->trans($message, [], 'auth'),
                ));
            }
        }

        if ($hasPassword) {
            $passwordForm->handleRequest($request);
            if ($passwordForm->isSubmitted() && $passwordForm->isValid()) {
                try {
                    $this->accountService->changePassword(
                        $user,
                        $passwordForm->get('checkPassword')->getData(),
                        $passwordForm->get('newPassword')->getData(),
                    );
                    $this->addFlash('success', $this->translator->trans('page_account.message_password_changed', [], 'auth'));

                    return $this->redirectToRoute($this->accountRoute);
                } catch (BadCredentialsException) {
                    $passwordForm->get('checkPassword')->addError(new FormError(
                        $this->translator->trans('page_account.error_current_password', [], 'auth'),
                    ));
                } catch (AccessDeniedException) {
                    $passwordForm->addError(new FormError(
                        $this->translator->trans('page_account.error_blocked', [], 'auth'),
                    ));
                }
            }
        }

        $this->pageMetadata?->addTitle($this->translator->trans('page_account.page_title', ['%email%' => $user->getEmail()], 'auth'));
        $providers = $user instanceof OAuthUserInterface ? $this->oauthProviders->names() : [];
        $links = $user instanceof OAuthUserInterface ? $this->oauthRepository?->findLinks($user) ?? [] : [];
        $canManageLinks = $fullyAuthenticated && $user->isLoginAllowed();
        $passkeys = $this->passkeys?->list($user) ?? [];
        $passkeyManagementAvailable = $this->passkeys !== null && $user->isLoginAllowed() && !$this->isGranted('IS_IMPERSONATOR');
        $canManagePasskeys = $fullyAuthenticated && $passkeyManagementAvailable;
        $hasPasskeyToRemove = $passkeys !== []
            && ((string) $user->getPassword() !== '' || $links !== [] || count($passkeys) > 1);

        return $this->render('@DvAuth/account/account.html.twig', [
            'account_form' => $accountForm,
            'password_form' => $hasPassword ? $passwordForm : null,
            'email_enabled' => $this->emailEnabled,
            'account_deletion' => $this->accountDeletion->isEnabled() && $user instanceof DeletableUserInterface,
            'account_route' => $this->accountRoute,
            'oauth_providers' => $providers,
            'oauth_links' => $links,
            'can_manage_links' => $canManageLinks,
            'can_unlink' => $canManageLinks && ($hasPassword || count($links) > 1),
            'fully_authenticated' => $fullyAuthenticated,
            'passkeys' => $passkeys,
            'show_passkeys' => $this->allowPasskeyLinking || $passkeys !== [],
            'can_link_passkey' => $canManagePasskeys && $this->allowPasskeyLinking,
            'can_remove_passkey' => $canManagePasskeys && $hasPasskeyToRemove,
            'passkey_needs_full_login' => $passkeyManagementAvailable && !$fullyAuthenticated
                && ($this->allowPasskeyLinking || $hasPasskeyToRemove),
        ]);
    }

    #[Route(path: '/account/confirm-email/{id}/{token}', name: 'user-account-confirm-email', requirements: ['id' => '\\d+'], defaults: ['_dv_auth_signed_link' => true], methods: ['GET', 'POST'])]
    public function confirmEmail(Request $request, string $id, string $token): Response
    {
        if (!$this->emailEnabled) {
            throw $this->createNotFoundException();
        }

        $email = $request->query->all()['email'] ?? null;
        $userId = filter_var($id, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);
        $canConfirm = false;
        $success = false;

        if ($request->isMethod('POST')) {
            $csrfToken = $request->getPayload()->all()['_token'] ?? null;
            if (!is_string($csrfToken) || !$this->isCsrfTokenValid('user-account-confirm-email', $csrfToken)) {
                throw new AccessDeniedHttpException('Invalid CSRF token.');
            }

            if ($userId !== false && is_string($email)) {
                $success = $this->accountService->confirmEmail($userId, $email, $token);
            }
        } elseif ($userId !== false && is_string($email)) {
            $canConfirm = $this->accountService->canConfirmEmail($userId, $email, $token);
        }

        $this->pageMetadata?->setLinkCanonical(null)
            ->addTitle($this->translator->trans('page_account_confirm_email.page_title', [], 'auth'));

        return $this->render('@DvAuth/account/confirm_email.html.twig', [
            'link_parameters' => ['id' => $id, 'email' => $email, 'token' => $token],
            'can_confirm' => $canConfirm,
            'success' => $success,
            'success_route' => $this->successRoute,
        ], new Response(status: $canConfirm || $success ? Response::HTTP_OK : Response::HTTP_BAD_REQUEST));
    }
}
