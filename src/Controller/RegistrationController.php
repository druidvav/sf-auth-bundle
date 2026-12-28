<?php

namespace Druidvav\AuthBundle\Controller;

use Druidvav\AuthBundle\Form\RegistrationForm;
use Druidvav\AuthBundle\Registration\RegistrationResult;
use Druidvav\AuthBundle\Registration\RegistrationService;
use Druidvav\PageMetadataBundle\PageMetadata;
use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\Form\FormError;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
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
            } else {
                $result = $this->registration->register($form->getData(), $form->get('newPassword')->getData());
                if ($result !== RegistrationResult::DuplicateEmail) {
                    return $this->redirectToRoute('user-register-result', ['result' => match ($result) {
                        RegistrationResult::Success => 'success',
                        RegistrationResult::Failed => 'fail',
                        RegistrationResult::MailFailed => 'fail-mail',
                    }]);
                }

                $form->get('email')->addError(new FormError($this->translator->trans('page_register.error_email_already_registered', [], 'auth')));
            }
        }

        $this->pageMetadata?->addTitle($this->translator->trans('page_register.page_title', [], 'auth'));

        return $this->render('@DvAuth/registration/register.html.twig', ['form' => $form], $response);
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
}
