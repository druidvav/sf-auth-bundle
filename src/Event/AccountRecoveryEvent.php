<?php

namespace Druidvav\AuthBundle\Event;

use Druidvav\AuthBundle\Contract\AuthUserInterface;

final readonly class AccountRecoveryEvent
{
    /** After preparing the restore email, before sending it. */
    public const string RESTORE_REQUESTED = 'dv_auth.recovery.restore_requested';
    public const string RESTORE_LINK_SENT = 'dv_auth.recovery.restore_link_sent';

    /** Inside the transaction that saves the new password. */
    public const string PASSWORD_CHANGED = 'dv_auth.recovery.password_changed';
    public const string PASSWORD_CHANGE_NOTICE_SENT = 'dv_auth.recovery.password_change_notice_sent';

    /** Inside the transaction that confirms the email address. */
    public const string EMAIL_CONFIRMING = 'dv_auth.recovery.email_confirming';
    public const string EMAIL_CONFIRMED = 'dv_auth.recovery.email_confirmed';

    public const string CONFIRMATION_RESENT = 'dv_auth.recovery.confirmation_resent';

    public function __construct(public AuthUserInterface $user) {}
}
