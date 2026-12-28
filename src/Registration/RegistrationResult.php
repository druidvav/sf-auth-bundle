<?php

namespace Druidvav\AuthBundle\Registration;

enum RegistrationResult
{
    case Success;
    case DuplicateEmail;
    case Failed;
    case MailFailed;
}
