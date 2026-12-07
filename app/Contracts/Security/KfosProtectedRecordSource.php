<?php

namespace App\Contracts\Security;

/** A source-backed original SO/Production record version/status, not caller data.
 * Independent source needed before an actual protected COMMIT integration.
 */
interface KfosProtectedRecordSource
{
    public function matchesCurrent(string $module, int $recordId, string $expectedStatus, int $expectedVersion): bool;
}
