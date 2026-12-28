<?php

namespace Druidvav\AuthBundle\Recovery;

use Symfony\Component\RateLimiter\RateLimiterFactoryInterface;

final class RecoveryLimiter
{
    public function __construct(
        private readonly RateLimiterFactoryInterface $resetIpLimiter,
        private readonly RateLimiterFactoryInterface $resetEmailLimiter,
        private readonly RateLimiterFactoryInterface $resendLimiter,
    ) {}

    public function allowReset(string $ip, string $email): bool
    {
        $ip = trim($ip);
        $packedIp = @inet_pton($ip);
        if ($packedIp !== false) {
            // Treat an IPv4 address and its IPv4-mapped IPv6 form as one client.
            $ip = str_starts_with($packedIp, str_repeat("\0", 10) . "\xff\xff")
                ? substr($packedIp, 12)
                : $packedIp;
        }

        $ipLimit = $this->resetIpLimiter->create(hash('sha256', $ip))->consume();
        $emailLimit = $this->resetEmailLimiter->create(hash('sha256', mb_strtolower(trim($email))))->consume();

        return $ipLimit->isAccepted() && $emailLimit->isAccepted();
    }

    public function allowResend(int $userId): bool
    {
        return $this->resendLimiter->create((string) $userId)->consume()->isAccepted();
    }
}
