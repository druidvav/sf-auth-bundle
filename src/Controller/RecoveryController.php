<?php

namespace Druidvav\AuthBundle\Controller;

use Druidvav\AuthBundle\Contract\AuthUserInterface;
use Druidvav\AuthBundle\Form\PasswordResetForm;
use Druidvav\AuthBundle\Form\PasswordResetRequestForm;
use Druidvav\AuthBundle\Recovery\AccountRecovery;
use Druidvav\AuthBundle\Recovery\RecoveryLimiter;
use Druidvav\PageMetadataBundle\PageMetadata;
use Exception;
use Psr\Log\LoggerInterface;
use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Bundle\SecurityBundle\Security;
use Symfony\Component\Form\FormError;
use Symfony\Component\HttpFoundation\RedirectResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Routing\Attribute\Route;
use Symfony\Component\Security\Core\Exception\UserNotFoundException;
use Symfony\Component\Security\Core\Signature\Exception\ExpiredSignatureException;
use Symfony\Component\Security\Core\Signature\Exception\InvalidSignatureException;
use Symfony\Component\Security\Http\Attribute\IsCsrfTokenValid;
use Symfony\Component\Security\Http\Attribute\IsGranted;
use Symfony\Contracts\Translation\TranslatorInterface;

class RecoveryController extends AbstractController
{
    public function __construct(
        private readonly AccountRecovery $recovery,
        private readonly RecoveryLimiter $limiter,
        private readonly TranslatorInterface $translator,
        private readonly LoggerInterface $logger,
        private readonly string $successRoute,
        private readonly string $loginRoute = 'user-login',
        private readonly string $accountRoute = 'user-account',
        private readonly ?PageMetadata $pageMetadata = null,
    ) {
    }

    public static function getSubscribedServices(): array
    {
        return parent::getSubscribedServices() + [Security::class => Security::class];
    }

    #[Route(path: '/password-reset', name: 'user-password-reset', methods: ['GET', 'POST'])]
    public function passwordReset(Request $request): Response
    {
        $form = $this->createForm(PasswordResetRequestForm::class, []);
        $form->handleRequest($request);
        $status = Response::HTTP_OK;

        if ($form->isSubmitted() && $form->isValid()) {
            $email = $form->get('email')->getData();
            if ($this->limiter->allowReset($request->getClientIp() ?? 'unknown', $email)) {
                try {
                    $this->recovery->requestRestore($email);
                } catch (Exception $exception) {
                    $this->logger->error('Could not process password reset request.', ['exception' => $exception]);
                }

                $this->addFlash('success', $this->translator->trans('page_password_reset.message_success', [], 'auth'));
                return $this->redirectToRoute($this->loginRoute);
            }

            $form->addError(new FormError($this->translator->trans('page_password_reset.error_too_many_attempts', [], 'auth')));
            $status = Response::HTTP_TOO_MANY_REQUESTS;
        }

        $this->pageMetadata?->addTitle($this->translator->trans('page_password_reset.page_title', [], 'auth'));
        return $this->render('@DvAuth/recovery/password_reset.html.twig', [
            'form' => $form,
            'login_route' => $this->loginRoute,
        ], new Response(status: $status));
    }

    #[Route(path: '/password-reset/{id}/{token}', name: 'user-password-set', requirements: ['id' => '\\d+'], defaults: ['_dv_auth_signed_link' => true], methods: ['GET', 'POST'])]
    public function passwordSet(Request $request, string $id, string $token): Response
    {
        if ($this->isGranted('IS_AUTHENTICATED_REMEMBERED') && !$this->isGranted('IS_AUTHENTICATED_FULLY')) {
            return $this->redirectToRoute($this->loginRoute, status: Response::HTTP_SEE_OTHER);
        }

        $this->pageMetadata?->setLinkCanonical(null);
        $passwordRestored = false;

        try {
            $user = $this->recovery->getRestoreUser($id, $token);
            $form = $this->createForm(PasswordResetForm::class, ['email' => $user->getEmail()]);
            $form->handleRequest($request);
            if (!$form->isSubmitted() || !$form->isValid()) {
                $this->pageMetadata?->addTitle($this->translator->trans('page_password_set.page_title', [], 'auth'));

                return $this->render('@DvAuth/recovery/password_set.html.twig', [
                    'form' => $form,
                ]);
            }

            $this->recovery->restorePassword($user, $token, $form->get('newPassword')->getData());
            $passwordRestored = true;
        } catch (UserNotFoundException|InvalidSignatureException|ExpiredSignatureException) {
            $this->addFlash('error', $this->translator->trans('page_password_set.error_invalid_code', [], 'auth'));
        } catch (Exception $exception) {
            $this->logger->critical('Could not complete password reset.', ['exception' => $exception]);
            $this->addFlash('error', $this->translator->trans('page_password_set.error_internal', [], 'auth'));
        }

        $logout = null;
        if ($passwordRestored) {
            $security = $this->container->get(Security::class);
            $currentUser = $security->getUser();
            if ($currentUser instanceof AuthUserInterface && $currentUser->getId() === $user->getId()) {
                $logout = $security->logout(false);
            }
            $this->addFlash('success', $this->translator->trans('page_password_set.message_success', [], 'auth'));
        }

        return new RedirectResponse(
            $this->generateUrl($this->loginRoute),
            Response::HTTP_SEE_OTHER,
            $logout?->headers->all() ?? [],
        );
    }

    #[Route(path: '/confirm/resend', name: 'user-confirm-resend', methods: ['POST'])]
    #[IsGranted('IS_AUTHENTICATED_REMEMBERED')]
    #[IsCsrfTokenValid('user-confirm-resend')]
    public function resend(): RedirectResponse
    {
        $user = $this->getUser();
        if (!$user instanceof AuthUserInterface || null === ($userId = $user->getId())) {
            throw $this->createAccessDeniedException();
        }

        if ($user->isEmailConfirmed()) {
            return $this->redirectToRoute($this->accountRoute);
        }

        try {
            $parameters = ['%email%' => $user->getEmail()];
            if (!$this->limiter->allowResend($userId)) {
                $this->addFlash('error', $this->translator->trans('page_confirm.error_too_many_attempts', $parameters, 'auth'));
            } elseif ($this->recovery->resendConfirmation($user)) {
                $this->addFlash('success', $this->translator->trans('page_confirm.message_sent', $parameters, 'auth'));
            }
        } catch (Exception $exception) {
            $this->logger->critical('Could not resend email confirmation.', ['exception' => $exception]);
        }

        return $this->redirectToRoute($this->accountRoute);
    }

    #[Route(path: '/confirm/{id}/{token}', name: 'user-confirm', requirements: ['id' => '\\d+'], defaults: ['_dv_auth_signed_link' => true], methods: ['GET'])]
    public function confirm(string $id, string $token): Response
    {
        $this->pageMetadata?->setLinkCanonical(null)->addTitle($this->translator->trans('page_confirm.page_title', [], 'auth'));
        $success = false;

        try {
            $this->recovery->activate($id, $token);
            $success = true;
            $message = 'page_confirm.message_success';
        } catch (UserNotFoundException|InvalidSignatureException|ExpiredSignatureException) {
            $message = 'page_confirm.error_invalid_code';
        } catch (Exception $exception) {
            $this->logger->critical('Could not confirm email address.', ['exception' => $exception]);
            $message = 'page_confirm.error_internal';
        }

        return $this->render('@DvAuth/recovery/confirmation.html.twig', [
            'success' => $success,
            'message' => $this->translator->trans($message, [], 'auth'),
            'success_route' => $this->successRoute,
        ]);
    }
}
