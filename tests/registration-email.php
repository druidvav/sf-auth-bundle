<?php

namespace Druidvav\AuthBundle\Tests;

use DateTimeImmutable;
use Druidvav\AuthBundle\Email\AccountEmailFactory;
use Druidvav\AuthBundle\Email\EmailContext;
use Druidvav\AuthBundle\Email\SignedAccountLink;
use Druidvav\DvEmailBundle\Message\Config;
use Druidvav\DvEmailBundle\Message\Message;
use Symfony\Bridge\Twig\Extension\RoutingExtension;
use Symfony\Component\DependencyInjection\ServiceLocator;
use Symfony\Component\Routing\Generator\UrlGenerator;
use Symfony\Component\Routing\RequestContext;
use Twig\Environment;
use Twig\Loader\ArrayLoader;
use Twig\Loader\ChainLoader;
use Twig\Loader\FilesystemLoader;

require __DIR__ . '/bootstrap.php';

$user = new TestUser();
$factory = new AccountEmailFactory(new EmailContext('Example & Partners', 'example.test', 'support@example.test'));
$factory->setDvEmailLocator(new ServiceLocator(['default' => static fn () => new Message()]));

foreach (['/{_locale}/user', '/user'] as $prefix) {
    $routes = loadAuthRoutes();
    $routes->addPrefix($prefix);
    $context = new RequestContext(host: 'example.test', scheme: 'https');
    $context->setParameter('_locale', 'ru');
    $twig = new Environment(new ChainLoader([
        new ArrayLoader(['email/email.html.twig' => '<html><body>{% block body %}{% endblock %}</body></html>']),
        new FilesystemLoader(dirname(__DIR__) . '/templates'),
    ]), ['strict_variables' => true, 'autoescape' => 'name']);
    $twig->addExtension(new RoutingExtension(new UrlGenerator($routes, $context)));

    $config = new Config();
    $config->setTwig($twig);
    $config->setTemplatePath('email');

    foreach ([
        'en' => 'Welcome to example.test',
        'ru' => 'Добро пожаловать на example.test',
        'hy' => 'Բարի գալուստ example.test',
        'de' => 'Willkommen bei example.test',
    ] as $locale => $expectedSubject) {
        $message = $factory->welcome($user)->setLocale($locale);
        $subject = $config->render($config->getSubjectTemplatePath($message), $message->getVars());
        $html = $config->render($config->getHtmlBodyTemplatePath($message), $message->getVars());
        check(trim($subject) === $expectedSubject, 'The welcome subject did not use the email language.');
        check(str_contains($html, 'Example &amp; Partners'), 'The welcome email lost the project name.');
        check(!str_contains($html, '/confirm/') && !array_key_exists('token', $message->getVars()), 'The welcome email received an activation link.');
    }

    foreach ([
        'en' => ['Confirm your email address at example.test', 'Confirm email address', '2030-02-15 14:30'],
        'ru' => ['Подтвердите адрес электронной почты на example.test', 'Подтвердить электронную почту', '15.02.2030 14:30'],
        'hy' => ['Հաստատեք ձեր էլեկտրոնային փոստի հասցեն example.test կայքում', 'Հաստատել էլեկտրոնային փոստի հասցեն', '15.02.2030 14:30'],
    ] as $locale => [$expectedSubject, $button, $expiry]) {
        $link = new SignedAccountLink('confirmation-token', new DateTimeImmutable('2030-02-15T18:30:00+04:00'));
        $message = $factory->registration($user, $link, 'private-fixture-password')->setLocale($locale);
        $subject = $config->render($config->getSubjectTemplatePath($message), $message->getVars());
        $html = $config->render($config->getHtmlBodyTemplatePath($message), $message->getVars());

        check(trim($subject) === $expectedSubject, 'The confirmation subject did not use the email language.');
        check(str_contains($html, 'Example &amp; Partners'), 'The project name is missing or unescaped.');
        check(!str_contains(strip_tags($html), 'example.test'), 'The email body repeated the project domain.');
        check(str_contains($html, $expiry . ' (UTC)'), 'The confirmation deadline did not use the token expiry in UTC.');
        check(!str_contains($html, 'private-fixture-password'), 'The email exposed a password.');
        check(preg_match('/href="([^"]+)" class="btn-primary">([^<]+)<\/a>/', $html, $anchor) === 1, 'The email did not render a confirmation button.');
        check($anchor[2] === $button, 'The confirmation button did not use the email language.');
        $url = parse_url(html_entity_decode($anchor[1], ENT_QUOTES | ENT_HTML5, 'UTF-8'));
        check($url['scheme'] === 'https' && $url['host'] === 'example.test', 'The confirmation button did not use an absolute site URL.');
        check($url['path'] === str_replace('{_locale}', $locale, $prefix) . '/confirm/15/confirmation-token', 'The confirmation link lost its route or locale.');
        parse_str($url['query'], $query);
        $expectedQuery = [
            'utm_source' => 'email',
            'utm_medium' => 'transaction',
            'utm_campaign' => 'user-registration/' . $locale,
        ];
        if ($prefix === '/user') {
            $expectedQuery = ['_locale' => $locale] + $expectedQuery;
        }
        check($query === $expectedQuery, 'The confirmation link did not preserve its query parameters.');

        $preview = $factory->registration($user, SignedAccountLink::preview())->setLocale($locale);
        $html = $config->render($config->getHtmlBodyTemplatePath($preview), $preview->getVars());
        check(str_contains($html, '/confirm/15/preview'), 'The preview did not render with its placeholder token.');
        check(!str_contains($html, '1970') && !str_contains($html, '(UTC)'), 'The preview rendered a placeholder deadline.');

        $subjects = [];
        foreach ([true, false] as $added) {
            $notice = $factory->passkeyChanged($user, $added)->setLocale($locale);
            $subjects[] = $config->render($config->getSubjectTemplatePath($notice), $notice->getVars());
            $html = $config->render($config->getHtmlBodyTemplatePath($notice), $notice->getVars());
            check($notice->getTo() === $user->getEmail(), 'The passkey notice was sent to the wrong user.');
            check(str_contains($html, 'support@example.test') && str_contains($html, $user->getEmail()), 'Passkey notice lacks contact information.');
        }
        check($subjects[0] !== $subjects[1], 'Passkey addition and removal have identical subjects.');

        $targetEmail = 'new+profile@example.test';
        $pending = $factory->emailChangeRequested($user, $targetEmail, $link)->setLocale($locale);
        $subject = $config->render($config->getSubjectTemplatePath($pending), $pending->getVars());
        $html = $config->render($config->getHtmlBodyTemplatePath($pending), $pending->getVars());
        check($pending->getTo() === $targetEmail && $user->getEmail() !== $targetEmail, 'The email change message did not target the proposed address.');
        check(str_contains($subject, 'example.test') && str_contains($html, $targetEmail), 'The email change message lost account context.');
        check(str_contains($html, $expiry . ' (UTC)'), 'The email change deadline did not use the token expiry in UTC.');
        check(preg_match('/href="([^"]+)" class="btn-primary">/', $html, $anchor) === 1, 'The email change message did not render a confirmation button.');
        $url = parse_url(html_entity_decode($anchor[1], ENT_QUOTES | ENT_HTML5, 'UTF-8'));
        check($url['path'] === str_replace('{_locale}', $locale, $prefix) . '/account/confirm-email/15/confirmation-token', 'The email change link lost its route or locale.');
        parse_str($url['query'], $query);
        check($query['email'] === $targetEmail, 'The email change link lost its exact destination address.');
        check($query['utm_campaign'] === 'user-email-change-requested/' . $locale, 'The email change link lost its tracking parameters.');
        check($prefix !== '/user' || $query['_locale'] === $locale, 'The email change link lost its locale query parameter.');
    }
}

echo "Registration and email change messages, localized routes, tracking, deadline and preview passed.\n";
