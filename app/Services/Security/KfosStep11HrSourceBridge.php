<?php

namespace App\Services\Security;

use App\Contracts\Security\KfosTrustedHrInactiveSource;
use App\Models\User;
use Illuminate\Auth\Access\AuthorizationException;

/**
 * Step 11 source-gated domain bridge, disabled by default. Step 9 still owns
 * the synthetic status-writing transaction. No production HR route is added.
 * Source verifies a real original authorized intention, NOT a forged input.
 * Integration with an approved HR event writer remains a release blocker.
 */
final class KfosStep11HrSourceBridge
{
    public function __construct(private KfosOriginalHrRevocationCoordinator $coordinator) {}

    /** @return array{event_id:int,new_hr_commit:bool} */
    public function inactivate(User $actor, int $masterId, string $eventReference): array
    {
        if (config('kfos_step11.source_bridge_enabled', false) !== true
            || config('kfos_step9.hr_revocation_coordinator_enabled', false) !== true
            || config('kfos_step8.epoch_admission_enabled', false) !== true) {
            throw new AuthorizationException('Step 11 HR source integration is not activated.');
        }
        if ($masterId < 1 || ! preg_match('/^[A-Za-z0-9][A-Za-z0-9._:-]{7,99}$/D', $eventReference)
            || ! app()->bound(KfosTrustedHrInactiveSource::class)) {
            throw new AuthorizationException('Trusted original HR source is unavailable.');
        }
        $proof = app(KfosTrustedHrInactiveSource::class)
            ->verifyPrecommit((int) $actor->getKey(), $masterId, $eventReference);
        if (! is_array($proof) || ($proof['verified'] ?? null) !== true
            || ($proof['actor_user_id'] ?? null) !== (int) $actor->getKey()
            || ($proof['employee_master_id'] ?? null) !== $masterId
            || ($proof['event_reference'] ?? null) !== $eventReference
            || ($proof['transition'] ?? null) !== 'Active->Inactive') {
            throw new AuthorizationException('Original authorized HR intent not verified.');
        }
        // Step 9 independently rechecks current authenticated genuine SysAdmin,
        // original Master/account, barrier, source event identity and generations.
        $eventId = $this->coordinator->prepare($actor, $masterId, $eventReference);
        return [
            'event_id' => $eventId,
            'new_hr_commit' => $this->coordinator->commitInactive($actor, $eventId),
        ];
    }
}
