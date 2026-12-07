<?php

namespace App\Contracts\Security;

/**
 * An independently verified, READ-ONLY proof adapter for actual physical
 * session / Remember me deletion evidence. No production binding is shipped.
 * Never store or return raw cookies, session IDs, tokens or hashable secrets.
 * Workers must perform actual deletion independently and durably, then this
 * contract reads original source evidence at journal-commit time.
 */
interface KfosOriginalContinuationEvidence
{
    /** @param array<string,int|string> $original @return array<string,mixed>|null */
    public function initialFailure(array $original, string $kind, string $safeIssueReference): ?array;

    /** @param array<string,int|string> $original @return array<string,mixed>|null */
    public function completedRetry(array $original, string $kind, string $safeIssueReference, string $attemptReference): ?array;
}
