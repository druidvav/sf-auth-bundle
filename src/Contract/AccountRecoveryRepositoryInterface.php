<?php

namespace Druidvav\AuthBundle\Contract;

use Druidvav\AuthBundle\Recovery\AccountRecoveryState;

interface AccountRecoveryRepositoryInterface extends AuthUserRepositoryInterface
{
    /** Read and lock the current state in the active transaction without refreshing the managed user. */
    public function lockAccountRecoveryState(int $id): ?AccountRecoveryState;
}
