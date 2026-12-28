<?php

namespace Druidvav\AuthBundle\Contract;

use Druidvav\DvEmailBundle\UserInterface as EmailUserInterface;

// Preserve compatibility with the email bundle when its contract is available.
if (interface_exists(EmailUserInterface::class)) {
    /** @internal */
    interface AuthEmailUserInterface extends EmailUserInterface {}
} else {
    /** @internal */
    interface AuthEmailUserInterface {}
}
