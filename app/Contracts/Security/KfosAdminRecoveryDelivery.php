<?php

namespace App\Contracts\Security;

/** Only an independently configured, tested company mailer may implement this.
 * Tokens/URLs are delivered to the intended mailbox, never stored in audit.
 * The production container deliberately does not bind an implementation.
 */
interface KfosAdminRecoveryDelivery
{
    public function deliverVerification(string $companyEmail, string $verificationUrl): void;

    public function deliverPasswordReset(string $companyEmail, string $passwordResetUrl): void;
}
