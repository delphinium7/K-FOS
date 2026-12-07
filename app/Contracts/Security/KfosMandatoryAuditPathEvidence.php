<?php

namespace App\Contracts\Security;

/** Not bound in production. A real adapter must verify the ORIGINAL mandatory
 * SO/Production path dependency map, actual durable writes and pending events.
 */
interface KfosMandatoryAuditPathEvidence
{
    /** @return array<string,mixed>|null */
    public function verify(string $module, string $action): ?array;
}
