<?php

namespace App\Contracts\Security;

/** Genuine company-email eligibility must be independently configured.
 * Never assume a public email provider or arbitrary syntax-valid address
 * qualifies as an approved company mailbox.
 */
interface KfosCompanyRecoveryEmailPolicy
{
    public function eligible(string $email): bool;
}
