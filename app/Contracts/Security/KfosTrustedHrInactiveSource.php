<?php

namespace App\Contracts\Security;

/**
 * A future independently authenticated HR source, NOT a browser-submitted flag.
 * No implementation is bound by Step 11. This is a pre-commit authorization
 * intent check; the real HR writer/transaction and source provenance remain
 * subject to integration review. Never use a synthetic provider in production.
 */
interface KfosTrustedHrInactiveSource
{
    /**
     * @return array<string,mixed>|null Must provide exact identities and verified=true.
     */
    public function verifyPrecommit(int $actorUserId, int $originalMasterId, string $eventReference): ?array;
}
