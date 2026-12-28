<?php

namespace Druidvav\AuthBundle\Tests;

use Druidvav\AuthBundle\Recovery\RecoveryLimiter;
use Symfony\Component\Cache\Adapter\ArrayAdapter;
use Symfony\Component\Lock\LockFactory;
use Symfony\Component\Lock\Store\InMemoryStore;
use Symfony\Component\RateLimiter\RateLimiterFactory;
use Symfony\Component\RateLimiter\Storage\CacheStorage;

require __DIR__ . '/bootstrap.php';

function createRecoveryLimiter(CacheStorage $storage, LockFactory $locks): RecoveryLimiter
{
    return new RecoveryLimiter(
        new RateLimiterFactory(['id' => 'reset_ip', 'policy' => 'fixed_window', 'limit' => 2, 'interval' => '10 minutes'], $storage, $locks),
        new RateLimiterFactory(['id' => 'reset_email', 'policy' => 'fixed_window', 'limit' => 2, 'interval' => '10 minutes'], $storage, $locks),
        new RateLimiterFactory(['id' => 'resend', 'policy' => 'fixed_window', 'limit' => 6, 'interval' => '1 day'], $storage, $locks),
    );
}

$cache = new ArrayAdapter();
$locks = new LockFactory(new InMemoryStore());
$limiter = createRecoveryLimiter(new CacheStorage($cache), $locks);
$otherLimiter = createRecoveryLimiter(new CacheStorage($cache), $locks);

check($limiter->allowReset(' 2001:0DB8:0:0:0:0:0:1 ', 'one@example.com'), 'First reset from the IPv6 client was denied.');
check($otherLimiter->allowReset('2001:db8::1', 'two@example.com'), 'Second reset from the IPv6 client was denied.');
check(!$limiter->allowReset('2001:db8::1', 'three@example.com'), 'Reset IP limit was bypassed using an equivalent IPv6 address.');

check($limiter->allowReset('192.0.2.1', 'four@example.com'), 'First reset from the IPv4 client was denied.');
check($limiter->allowReset('::ffff:c000:201', 'five@example.com'), 'Second reset from the IPv4 client was denied.');
check(!$limiter->allowReset('192.0.2.1', 'six@example.com'), 'Reset IP limit was bypassed using an IPv4-mapped IPv6 address.');

check($limiter->allowReset('192.0.2.2', ' Account@Example.com '), 'First reset for the email address was denied.');
check($otherLimiter->allowReset('192.0.2.3', 'account@example.com'), 'Second reset for the email address was denied.');
check(!$limiter->allowReset('192.0.2.4', 'account@example.com'), 'Reset email limit was bypassed using a different IP address or email casing.');
check($limiter->allowReset('192.0.2.5', 'another@example.com'), 'One email address used another email address quota.');

for ($attempt = 0; $attempt < 6; ++$attempt) {
    check($limiter->allowResend(15), 'Confirmation resend was denied before exhausting the quota.');
}
check(!$otherLimiter->allowResend(15), 'Confirmation resend was accepted after exhausting the quota.');
check($limiter->allowResend(16), 'One account used another account quota.');

echo "Recovery limiter checks passed.\n";
