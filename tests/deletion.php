<?php

namespace Druidvav\AuthBundle\Tests;

use Closure;
use DateTime;
use Druidvav\AuthBundle\Command\DeleteDueAccountsCommand;
use Druidvav\AuthBundle\Contract\AccountDeletionRepositoryInterface;
use Druidvav\AuthBundle\Contract\AuthUserInterface;
use Druidvav\AuthBundle\Contract\DeletableUserInterface;
use Druidvav\AuthBundle\Controller\AccountDeletionController;
use Druidvav\AuthBundle\Deletion\AccountDeletion;
use Druidvav\AuthBundle\Email\AccountEmailFactory;
use Druidvav\AuthBundle\Email\AccountLinkSigner;
use Druidvav\AuthBundle\Email\AuthMailer;
use Druidvav\AuthBundle\Email\EmailContext;
use Druidvav\DvEmailBundle\Message\Message;
use LogicException;
use Psr\Log\LoggerInterface;
use Psr\Log\NullLogger;
use RuntimeException;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\ArrayInput;
use Symfony\Component\Console\Output\BufferedOutput;
use Symfony\Component\Console\Output\OutputInterface;
use Symfony\Component\DependencyInjection\Container;
use Symfony\Component\DependencyInjection\ServiceLocator;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\HttpFoundation\Session\Session;
use Symfony\Component\HttpFoundation\Session\Storage\MockArraySessionStorage;
use Symfony\Component\HttpKernel\Exception\NotFoundHttpException;
use Symfony\Component\PropertyAccess\PropertyAccess;
use Symfony\Component\Routing\Exception\MethodNotAllowedException;
use Symfony\Component\Routing\Exception\ResourceNotFoundException;
use Symfony\Component\Routing\Generator\UrlGenerator;
use Symfony\Component\Routing\Matcher\UrlMatcher;
use Symfony\Component\Routing\RequestContext;
use Symfony\Component\Routing\Route;
use Symfony\Component\Security\Core\Authentication\AuthenticationTrustResolver;
use Symfony\Component\Security\Core\Authentication\Token\RememberMeToken;
use Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorage;
use Symfony\Component\Security\Core\Authentication\Token\UsernamePasswordToken;
use Symfony\Component\Security\Core\Authorization\AccessDecisionManager;
use Symfony\Component\Security\Core\Authorization\AuthorizationChecker;
use Symfony\Component\Security\Core\Authorization\Voter\AuthenticatedVoter;
use Symfony\Component\Security\Core\Exception\AccessDeniedException;
use Symfony\Component\Security\Csrf\CsrfTokenManager;
use Symfony\Component\Security\Csrf\TokenStorage\SessionTokenStorage;
use Symfony\Component\Translation\Loader\YamlFileLoader;
use Symfony\Component\Translation\Translator;
use Twig\Environment;
use Twig\Loader\ArrayLoader;
use Twig\Loader\ChainLoader;
use Twig\Loader\FilesystemLoader;
use Twig\TwigFilter;
use Twig\TwigFunction;

require __DIR__ . '/bootstrap.php';

$user = new class extends TestUser implements DeletableUserInterface {
    private ?DateTime $awaitsDeletionAt = null;

    public function getAwaitsDeletionAt(): ?DateTime
    {
        return $this->awaitsDeletionAt;
    }

    public function setAwaitsDeletionAt(?DateTime $awaitsDeletionAt): self
    {
        $this->awaitsDeletionAt = $awaitsDeletionAt;

        return $this;
    }
};

$repository = new class implements AccountDeletionRepositoryInterface {
    public array $saved = [];
    public int $cleanups = 0;
    public bool $failSave = false;

    public function findById(int $id): ?AuthUserInterface
    {
        return null;
    }

    public function findByEmail(string $email): ?AuthUserInterface
    {
        return null;
    }

    public function saveDeletion(DeletableUserInterface $user): void
    {
        if ($this->failSave) {
            throw new RuntimeException('Simulated save failure.');
        }

        $this->saved[] = $user->getAwaitsDeletionAt();
    }

    public function deleteDueAccounts(LoggerInterface $logger): void
    {
        $this->cleanups++;
        $logger->info('Checked due accounts.');
    }
};

$message = new class (static fn () => $repository->saved) extends Message {
    public int $sends = 0;

    public function __construct(private Closure $savedDeletionDates)
    {
        parent::__construct();
    }

    public function send(string $alias = 'default'): Message
    {
        check(($this->savedDeletionDates)() === [$this->getValue('user')->getAwaitsDeletionAt()], 'Deletion was not saved before sending.');
        $this->sends++;

        return $this;
    }
};

$emailContext = new EmailContext('Example', 'example.com', 'support@example.com');
$factory = new AccountEmailFactory($emailContext);
$factory->setDvEmailLocator(new ServiceLocator(['default' => static fn () => $message]));
$mailer = new AuthMailer($factory, new AccountLinkSigner(PropertyAccess::createPropertyAccessor(), 'isolated-deletion-test'));
$logger = new NullLogger();

$disabled = new AccountDeletion(false, $repository, $mailer);
check(!$disabled->isEnabled(), 'Account deletion is enabled.');
expectException(LogicException::class, fn () => $disabled->schedule($user), 'Disabled deletion accepted scheduling.');
expectException(LogicException::class, fn () => $disabled->cancel($user), 'Disabled deletion accepted cancellation.');
$disabled->deleteDueAccounts($logger);
check($repository->saved === [] && $repository->cleanups === 0 && $message->sends === 0, 'Disabled deletion caused a side effect.');

$deletion = new AccountDeletion(true, $repository, $mailer);
check($deletion->isEnabled(), 'Account deletion is disabled.');
$deletion->cancel($user);
check($repository->saved === [], 'Cancelling an unscheduled deletion saved it.');

$earliest = new DateTime('+1 week');
$deletion->schedule($user);
$scheduled = $user->getAwaitsDeletionAt();
check($scheduled !== null && $scheduled >= $earliest && $scheduled <= new DateTime('+1 week'), 'Deletion was not scheduled for one week later.');
check($message->getTemplate() === 'user-remove/en', 'Incorrect deletion template or locale.');
check($message->getTo() === $user->getEmail() && $message->getValue('user') === $user, 'Incorrect deletion recipient.');
check($message->sends === 1, 'Scheduling did not send a notification.');
check($message->getValue('email_context') === $emailContext, 'Deletion email context was omitted.');

$deletion->schedule($user);
check($user->getAwaitsDeletionAt() === $scheduled && $repository->saved === [$scheduled] && $message->sends === 1, 'Repeated scheduling changed the deletion or resent the notification.');

$deletion->cancel($user);
$deletion->cancel($user);
check($user->getAwaitsDeletionAt() === null && $repository->saved === [$scheduled, null] && $message->sends === 1, 'Cancellation did not clear the deletion exactly once.');

$repository->failSave = true;
expectException(RuntimeException::class, fn () => $deletion->schedule($user), 'Scheduling did not propagate a failed save.');
check($message->sends === 1 && $user->getAwaitsDeletionAt() === null, 'Failed scheduling sent a message or left the user queued for deletion.');

$output = new BufferedOutput(OutputInterface::VERBOSITY_VERY_VERBOSE);
$command = new DeleteDueAccountsCommand($deletion);
check($command->getName() === 'dv-auth:delete-due-accounts', 'Incorrect command name.');
check($command->run(new ArrayInput([]), $output) === Command::SUCCESS, 'Cleanup command failed.');
check($repository->cleanups === 1 && str_contains($output->fetch(), 'Checked due accounts.'), 'Cleanup command did not forward the console logger.');

$context = new RequestContext();
$disabledRoutes = loadAuthRoutes();
expectException(ResourceNotFoundException::class, fn () => (new UrlMatcher($disabledRoutes, $context))->match('/remove'), 'Disabled deletion exposed its route.');
$routes = loadAuthRoutes(accountDeletion: true);
$routes->addPrefix('/{_locale}/user');
$routes->add('profile', new Route('/{_locale}/user/profile'));
$context->setParameter('_locale', 'en');
$matcher = new UrlMatcher($routes, $context);
check($matcher->match('/en/user/remove')['_controller'] === AccountDeletionController::class . '::remove', 'Account deletion GET did not reach the bundled controller.');
$context->setMethod('POST');
check($matcher->match('/en/user/remove')['_route'] === 'user-remove', 'Account deletion POST could not be matched.');
$context->setMethod('PUT');
expectException(MethodNotAllowedException::class, fn () => $matcher->match('/en/user/remove'), 'Account deletion accepted PUT.');

$requests = new RequestStack();
$session = new Session(new MockArraySessionStorage());
$tokenStorage = new TokenStorage();
$authorizationChecker = new AuthorizationChecker($tokenStorage, new AccessDecisionManager([
    new AuthenticatedVoter(new AuthenticationTrustResolver()),
]));
$csrf = new CsrfTokenManager(storage: new SessionTokenStorage($requests));
$translator = new Translator('en');
$translator->addLoader('yaml', new YamlFileLoader());
$translator->addResource('yaml', dirname(__DIR__) . '/translations/auth.en.yml', 'en', 'auth');
$filesystem = new FilesystemLoader();
$filesystem->addPath(dirname(__DIR__) . '/templates', 'DvAuth');
$twig = new Environment(new ChainLoader([
    new ArrayLoader(['skeleton.twig' => '{% block body %}{% endblock %}']),
    $filesystem,
]), ['strict_variables' => true]);
$twig->addFilter(new TwigFilter('trans', $translator->trans(...)));
$twig->addFunction(new TwigFunction('csrf_token', fn (string $id) => $csrf->getToken($id)->getValue()));
$twig->addGlobal('app', ['user' => $user]);
$container = new Container();
$container->set('router', new UrlGenerator($routes, $context));
$container->set('request_stack', $requests);
$container->set('security.authorization_checker', $authorizationChecker);
$container->set('security.csrf.token_manager', $csrf);
$container->set('security.token_storage', $tokenStorage);
$container->set('twig', $twig);

$controller = new AccountDeletionController($deletion, $translator, 'profile');
$controller->setContainer($container);
$disabledController = new AccountDeletionController($disabled, $translator, 'profile');
$disabledController->setContainer($container);
$request = Request::create('/en/user/remove');
$request->setSession($session);
$requests->push($request);
expectException(NotFoundHttpException::class, fn () => $disabledController->remove($request), 'Disabled account deletion could be reached.');
expectException(AccessDeniedException::class, fn () => $controller->remove($request), 'Anonymous account deletion could be reached.');
$tokenStorage->setToken(new RememberMeToken($user, 'public'));
$repository->failSave = false;
$repository->saved = [];
expectException(AccessDeniedException::class, fn () => $controller->remove($request), 'A remembered session could open account deletion.');
$tokenStorage->setToken(new UsernamePasswordToken($user, 'public', $user->getRoles()));
$html = $controller->remove($request)->getContent();
check(str_contains($html, 'Delete your account') && str_contains($html, 'value="schedule"') && !str_contains($html, 'value="cancel"'), 'Idle account did not render the scheduling form.');
$requests->pop();

$request = Request::create('/en/user/remove', 'POST', ['action' => 'schedule', '_token' => 'invalid']);
$request->setSession($session);
$requests->push($request);
expectException(AccessDeniedException::class, fn () => $controller->remove($request), 'Scheduling accepted an invalid CSRF token.');
$request->request->set('_token', $csrf->getToken('account-deletion-cancel')->getValue());
expectException(AccessDeniedException::class, fn () => $controller->remove($request), 'Scheduling accepted a cancellation token.');
check($repository->saved === [] && $user->getAwaitsDeletionAt() === null, 'Invalid CSRF requests scheduled deletion.');
$request->request->set('_token', $csrf->getToken('account-deletion-schedule')->getValue());
$tokenStorage->setToken(new RememberMeToken($user, 'public'));
expectException(AccessDeniedException::class, fn () => $controller->remove($request), 'A remembered session could schedule account deletion.');
check($repository->saved === [] && $user->getAwaitsDeletionAt() === null, 'The rejected scheduling request modified the account.');
$tokenStorage->setToken(new UsernamePasswordToken($user, 'public', $user->getRoles()));
$response = $controller->remove($request);
check($response->getTargetUrl() === '/en/user/profile' && $user->getAwaitsDeletionAt() !== null, 'Scheduling did not redirect to the configured account route.');
check($session->getFlashBag()->get('success') === [$translator->trans('page_remove.message_scheduled', [], 'auth')], 'Scheduling did not flash its translated success message.');
$requests->pop();

$request = Request::create('/en/user/remove');
$request->setSession($session);
$requests->push($request);
$html = $controller->remove($request)->getContent();
check(str_contains($html, 'value="cancel"') && !str_contains($html, 'value="schedule"'), 'Scheduled account did not render its cancellation form.');
$requests->pop();

$request = Request::create('/en/user/remove', 'POST', ['action' => 'cancel']);
$request->setSession($session);
$requests->push($request);
expectException(AccessDeniedException::class, fn () => $controller->remove($request), 'Cancellation accepted a missing CSRF token.');
$request->request->set('_token', $csrf->getToken('account-deletion-cancel')->getValue());
$tokenStorage->setToken(new RememberMeToken($user, 'public'));
expectException(AccessDeniedException::class, fn () => $controller->remove($request), 'A remembered session could cancel account deletion.');
check(count($repository->saved) === 1 && $user->getAwaitsDeletionAt() !== null, 'The rejected cancellation request modified the account.');
$tokenStorage->setToken(new UsernamePasswordToken($user, 'public', $user->getRoles()));
$response = $controller->remove($request);
check($response->getTargetUrl() === '/en/user/profile' && $user->getAwaitsDeletionAt() === null, 'Cancellation did not redirect to the configured account route.');
check($session->getFlashBag()->get('success') === [$translator->trans('page_remove.message_canceled', [], 'auth')], 'Cancellation did not flash its translated success message.');
$requests->pop();

$repository->saved = [];
$deletionWithoutMail = new AccountDeletion(true, $repository, null);
$deletionWithoutMail->schedule($user);
$scheduled = $user->getAwaitsDeletionAt();
check($scheduled !== null && $repository->saved === [$scheduled], 'Scheduling without a mailer did not save the deletion.');
$deletionWithoutMail->cancel($user);
check($user->getAwaitsDeletionAt() === null && $repository->saved === [$scheduled, null], 'Cancellation without a mailer did not clear the deletion.');

echo "Account deletion service, routes, access and CSRF checks passed.\n";
