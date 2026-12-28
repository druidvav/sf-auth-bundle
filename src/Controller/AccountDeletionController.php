<?php

namespace Druidvav\AuthBundle\Controller;

use Druidvav\AuthBundle\Contract\DeletableUserInterface;
use Druidvav\AuthBundle\Deletion\AccountDeletion;
use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Routing\Attribute\Route;
use Symfony\Contracts\Translation\TranslatorInterface;

final class AccountDeletionController extends AbstractController
{
    public function __construct(
        private readonly AccountDeletion $accountDeletion,
        private readonly TranslatorInterface $translator,
        private readonly string $accountRoute,
    ) {
    }

    #[Route(path: '/remove', name: 'user-remove', methods: ['GET', 'POST'])]
    public function remove(Request $request): Response
    {
        if (!$this->accountDeletion->isEnabled()) {
            throw $this->createNotFoundException();
        }
        $this->denyAccessUnlessGranted('IS_AUTHENTICATED_REMEMBERED');
        $user = $this->getUser();
        if (!$user instanceof DeletableUserInterface) {
            throw $this->createAccessDeniedException();
        }

        if ($request->isMethod('POST')) {
            $payload = $request->getPayload();
            $action = $payload->getString('action');
            if (!in_array($action, ['schedule', 'cancel'], true)
                || !$this->isCsrfTokenValid('account-deletion-' . $action, $payload->getString('_token'))
            ) {
                throw $this->createAccessDeniedException('Invalid account deletion request.');
            }

            if ($action === 'cancel') {
                $this->accountDeletion->cancel($user);
                $this->addFlash('success', $this->translator->trans('page_remove.message_canceled', [], 'auth'));
            } else {
                $this->accountDeletion->schedule($user);
                $this->addFlash('success', $this->translator->trans('page_remove.message_scheduled', [], 'auth'));
            }

            return $this->redirectToRoute($this->accountRoute);
        }

        return $this->render('@DvAuth/deletion/remove.html.twig');
    }
}
