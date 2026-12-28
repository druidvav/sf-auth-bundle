<?php

namespace Druidvav\AuthBundle\Controller;

use Druidvav\AuthBundle\Form\RegistrationForm;
use Druidvav\AuthBundle\Passkey\PasskeyException;
use Druidvav\AuthBundle\Passkey\PasskeyService;
use Druidvav\AuthBundle\Registration\RegistrationResult;
use Druidvav\AuthBundle\Registration\RegistrationService;
use Druidvav\AuthBundle\Registration\Turnstile;
use Druidvav\PageMetadataBundle\PageMetadata;
use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\Form\FormError;
use Symfony\Component\Form\FormInterface;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Exception\NotFoundHttpException;
use Symfony\Component\RateLimiter\RateLimiterFactoryInterface;
use Symfony\Component\Routing\Attribute\Route;
use Symfony\Contracts\Translation\TranslatorInterface;

class RegistrationController extends AbstractController
{
    public function __construct(
        private readonly RegistrationService $registration,
        private readonly RateLimiterFactoryInterface $registrationLimiter,
        private readonly TranslatorInterface $translator,
        private readonly string $userClass,
        private readonly string $successRoute,
        private readonly ?PageMetadata $pageMetadata = null,
        private readonly ?PasskeyService $passkeys = null,
        private readonly bool $allowPasskeyRegistration = false,
        private readonly ?Turnstile $turnstile = null,
    ) {
    }

    #[Route(path: '/register', name: 'user-register', methods: ['GET', 'POST'])]
    public function register(Request $request): Response
    {
        if ($this->isGranted('IS_AUTHENTICATED_REMEMBERED')) {
            return $this->redirectToRoute($this->successRoute);
        }

        $form = $this->createForm(RegistrationForm::class, new ($this->userClass)());
        $form->handleRequest($request);
        $response = null;

        if ($form->isSubmitted() && $form->isValid()) {
            if (!$this->registrationLimiter->create($request->getClientIp() ?? 'unknown')->consume()->isAccepted()) {
                $form->addError(new FormError($this->translator->trans('page_register.error_too_many_attempts', [], 'auth')));
                $response = new Response(status: Response::HTTP_TOO_MANY_REQUESTS);
            } elseif ($this->turnstile !== null && !$this->turnstile->verify(
                $request->request->all()[Turnstile::RESPONSE_FIELD] ?? null,
                $request->getHost(),
            )) {
                $form->addError(new FormError($this->translator->trans('page_register.error_turnstile', [], 'auth')));
            } else {
                $result = $this->registration->register($form->getData(), $form->get('newPassword')->getData());
                if ($result !== RegistrationResult::DuplicateEmail) {
                    return $this->redirectToRoute('user-register-result', ['result' => $this->resultSlug($result)]);
                }

                $form->get('email')->addError(new FormError($this->translator->trans('page_register.error_email_already_registered', [], 'auth')));
            }
        }

        $this->pageMetadata?->addTitle($this->translator->trans('page_register.page_title', [], 'auth'));

        return $this->render('@DvAuth/registration/register.html.twig', [
            'form' => $form,
            'passkey_registration' => $this->allowPasskeyRegistration,
            'turnstile_site_key' => $this->turnstile?->siteKey,
            'turnstile_action' => Turnstile::ACTION,
        ], $response);
    }

    #[Route(path: '/register/passkey', name: 'dv_auth_passkey_registration', methods: ['GET'])]
    public function passkeyRegistration(): Response
    {
        $this->passkeyRegistrationService();
        if ($this->isGranted('IS_AUTHENTICATED_REMEMBERED')) {
            return $this->redirectToRoute($this->successRoute);
        }

        $this->pageMetadata?->addTitle($this->translator->trans('passkey.registration_title', [], 'auth'));

        return $this->render('@DvAuth/registration/passkey.html.twig', ['form' => $this->createPasskeyForm()]);
    }

    #[Route(path: '/register/passkey/options', name: 'dv_auth_passkey_registration_options', methods: ['POST'])]
    public function passkeyOptions(Request $request): JsonResponse
    {
        return $this->handlePasskeyRegistration($request, complete: false);
    }

    #[Route(path: '/register/passkey/complete', name: 'dv_auth_passkey_registration_complete', methods: ['POST'])]
    public function passkeyComplete(Request $request): JsonResponse
    {
        return $this->handlePasskeyRegistration($request, complete: true);
    }

    #[Route(path: '/register/{result}', name: 'user-register-result', requirements: ['result' => 'fail|success|fail-mail'], methods: ['GET'])]
    public function result(string $result): Response
    {
        $title = $result === 'fail' ? 'page_register_result.page_title_error' : 'page_register_result.page_title_success';
        $this->pageMetadata?->addTitle($this->translator->trans($title, [], 'auth'));

        return $this->render('@DvAuth/registration/result.html.twig', [
            'result' => $result,
            'success_route' => $this->successRoute,
        ]);
    }

    private function handlePasskeyRegistration(Request $request, bool $complete): JsonResponse
    {
        $passkeys = $this->passkeyRegistrationService();
        if ($this->isGranted('IS_AUTHENTICATED_REMEMBERED')) {
            throw $this->createAccessDeniedException();
        }

        $form = $this->createPasskeyForm();
        $form->handleRequest($request);
        if (!$form->isSubmitted() || !$form->isValid()) {
            return $this->invalidPasskeyForm($form);
        }

        $ip = $request->getClientIp() ?? 'unknown';
        $bucket = $complete ? $ip : 'passkey-options:' . $ip;
        if (!$this->registrationLimiter->create($bucket)->consume()->isAccepted()) {
            return $this->json([
                'error' => $this->translator->trans('page_register.error_too_many_attempts', [], 'auth'),
            ], Response::HTTP_TOO_MANY_REQUESTS);
        }

        $user = $form->getData();
        if (!$complete && $this->registration->emailAlreadyRegistered($user->getEmail())) {
            return $this->duplicatePasskeyEmail($form);
        }

        try {
            if (!$complete) {
                return $this->json(
                    $passkeys->registrationOptions($request->getSession(), signup: $user),
                    headers: ['Cache-Control' => 'no-store'],
                );
            }

            $credential = $request->request->all()['credential'] ?? null;
            $credential = is_string($credential) ? json_decode($credential, true, 32) : null;
            if (!is_array($credential)) {
                return $this->passkeyRegistrationError();
            }

            $verified = $passkeys->verifyRegistration($request->getSession(), $credential, signup: $user);
        } catch (PasskeyException) {
            return $this->passkeyRegistrationError();
        }

        $result = $this->registration->registerWithPasskey(
            $user,
            $passkeys,
            $verified,
            $this->translator->trans('passkey.default_name', [], 'auth'),
        );
        if ($result === RegistrationResult::DuplicateEmail) {
            return $this->duplicatePasskeyEmail($form);
        }

        return $this->json([
            'redirect' => $this->generateUrl('user-register-result', ['result' => $this->resultSlug($result)]),
        ]);
    }

    private function passkeyRegistrationService(): PasskeyService
    {
        if (!$this->allowPasskeyRegistration || $this->passkeys === null) {
            throw new NotFoundHttpException();
        }

        return $this->passkeys;
    }

    private function createPasskeyForm(): FormInterface
    {
        return $this->createForm(RegistrationForm::class, new ($this->userClass)(), [
            'action' => $this->generateUrl('dv_auth_passkey_registration_options'),
            'passkey_registration' => true,
            'csrf_token_id' => 'dv_auth_passkey_registration',
        ]);
    }

    private function duplicatePasskeyEmail(FormInterface $form): JsonResponse
    {
        $form->get('email')->addError(new FormError(
            $this->translator->trans('page_register.error_email_already_registered', [], 'auth'),
        ));

        return $this->invalidPasskeyForm($form);
    }

    private function invalidPasskeyForm(FormInterface $form): JsonResponse
    {
        return $this->json([
            'form' => $this->renderView('@DvAuth/registration/_passkey_form.html.twig', ['form' => $form->createView()]),
        ], Response::HTTP_UNPROCESSABLE_ENTITY, ['Cache-Control' => 'no-store']);
    }

    private function passkeyRegistrationError(): JsonResponse
    {
        return $this->json([
            'error' => $this->translator->trans('passkey.error', [], 'auth'),
        ], Response::HTTP_BAD_REQUEST);
    }

    private function resultSlug(RegistrationResult $result): string
    {
        return match ($result) {
            RegistrationResult::Success => 'success',
            RegistrationResult::Failed => 'fail',
            RegistrationResult::MailFailed => 'fail-mail',
        };
    }
}
