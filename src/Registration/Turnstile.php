<?php

namespace Druidvav\AuthBundle\Registration;

use SensitiveParameter;
use Symfony\Contracts\HttpClient\Exception\ExceptionInterface;
use Symfony\Contracts\HttpClient\HttpClientInterface;

final class Turnstile
{
    public const string ACTION = 'register';
    public const string RESPONSE_FIELD = 'cf-turnstile-response';

    public function __construct(
        private readonly HttpClientInterface $client,
        public readonly string $siteKey,
        #[SensitiveParameter] private readonly string $secretKey,
    ) {
    }

    public function verify(#[SensitiveParameter] mixed $token, string $hostname): bool
    {
        if (!is_string($token) || strlen($token) > 2048 || trim($token) === '' || trim($this->secretKey) === '') {
            return false;
        }

        try {
            $response = $this->client->request('POST', 'https://challenges.cloudflare.com/turnstile/v0/siteverify', [
                'body' => [
                    'secret' => $this->secretKey,
                    'response' => $token,
                ],
                'max_redirects' => 0,
                'timeout' => 3.0,
                'max_duration' => 5.0,
            ]);
            if ($response->getStatusCode() !== 200) {
                return false;
            }

            $data = $response->toArray();
        } catch (ExceptionInterface) {
            return false;
        }

        return ($data['success'] ?? false) === true
            && ($data['action'] ?? null) === self::ACTION
            && is_string($data['hostname'] ?? null)
            && strcasecmp($data['hostname'], $hostname) === 0;
    }
}
