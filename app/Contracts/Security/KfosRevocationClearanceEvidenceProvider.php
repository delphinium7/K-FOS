<?php

namespace App\Contracts\Security;

/**
 * No default implementation is registered. A separately reviewed, authorized
 * source must independently prove permanent invalidity of every pre-event
 * continuation, source-event identity, and mandatory audit durability.
 *
 * THIS IS A CONTRACT ONLY. Test-only fake providers cannot authorize release.
 */
interface KfosRevocationClearanceEvidenceProvider
{
    /**
     * @param array<string,int|string> $original Immutable identities and expected generations.
     * @return array<string,mixed>|null Null means no independently verifiable proof.
     */
    public function verify(array $original): ?array;
}
