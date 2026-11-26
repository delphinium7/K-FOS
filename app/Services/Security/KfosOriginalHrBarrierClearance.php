<?php

namespace App\Services\Security;

use App\Contracts\Security\KfosRevocationClearanceEvidenceProvider;
use App\Models\User;
use Illuminate\Auth\Access\AuthorizationException;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\DB;
use Throwable;

/**
 * STEP 10: OFF-BY-DEFAULT conditional clearance foundation, NOT an HR writer.
 * A real proof provider is deliberately NOT bound. The synthetic provider in
 * tests is NOT suitable for production authorization.
 *
 * PostgreSQL advisory lock matches Step 8/9 writers; original account rows,
 * event, epoch and immutable source-audit checks are fenced under transaction.
 * Only a matching original event/generation/barrier may be cleared. Clearing
 * a barrier never reactivates an Employee Master or a KFOS login account.
 *
 * Release blockers: independently source-backed HR events, global session
 * admission/physical deletion retries, audit fallback/recovery, and deployment.
 */
final class KfosOriginalHrBarrierClearance
{
    public function __construct(private KfosAuthorization $authorization) {}

    private function requireEnabled(): void
    {
        if (config('kfos_step10.barrier_clearance_enabled', false) !== true
            || config('kfos_step9.hr_revocation_coordinator_enabled', false) !== true
            || config('kfos_step8.epoch_admission_enabled', false) !== true) {
            throw new AuthorizationException('Barrier clearance is not activated.');
        }
    }

    private function checkActor(User $actor): void
    {
        $currentId = Auth::guard('web')->id();
        $current = DB::table('users')->where('id', $actor->getKey())->lockForUpdate()->first();
        $sessionVersion = session()->get('kfos_session_version');
        if ($currentId === null || (int) $currentId !== (int) $actor->getKey()
            || $current === null || $sessionVersion === null
            || (int) $sessionVersion !== (int) $current->session_version
            || ! $this->authorization->isSystemAdministrator($actor)) {
            throw new AuthorizationException('Current genuine System Administrator session required.');
        }
    }

    private function requireSourceAudit(int $accountId, string $reference, string $eventType): void
    {
        // security_audit_logs.details is JSONB (original Step 9 audit includes
        // original_event_reference). Never match unrelated accounts or events.
        $exists = DB::table('security_audit_logs')
            ->where('target_user_id', $accountId)
            ->where('event_type', $eventType)
            ->where('result', 'success')
            ->whereRaw("details->>'original_event_reference' = ?", [$reference])
            ->exists();
        if (! $exists) {
            throw new AuthorizationException('Mandatory original security audit unavailable.');
        }
    }

    /**
     * Returns TRUE if this request cleared a barrier, FALSE on an independently
     * verified already-cleared retry. Throws on unverified state. Never auto
     * clears on HR employment restoration or physical deletion alone.
     */
    public function clear(User $actor, int $originalEventId): bool
    {
        $this->requireEnabled();
        if ($originalEventId < 1) {
            throw new AuthorizationException('Valid original revocation identity required.');
        }
        $verifiedActor = false;
        $safeTargetId = null;
        try {
            return DB::transaction(function () use (
                $actor, $originalEventId, &$verifiedActor, &$safeTargetId
            ): bool {
                DB::select('SELECT pg_advisory_xact_lock(?, ?)', [20261111, 5]);
                $this->checkActor($actor);
                $verifiedActor = true;

                $event = DB::table('kfos_original_hr_revocation_events')
                    ->where('id', $originalEventId)->lockForUpdate()->first();
                if ($event === null) {
                    throw new AuthorizationException('Original revocation event unavailable.');
                }
                $safeTargetId = (int) $event->account_user_id;

                if ($event->state === 'cleared') {
                    // Duplicate delivered clearance is audit-idempotent; never
                    // change a newer barrier or issue additional credentials.
                    if (! DB::table('kfos_hr_revocation_clearance_evidence')
                        ->where('original_event_id', $originalEventId)
                        ->where('account_user_id', $safeTargetId)->exists()) {
                        throw new AuthorizationException('Clearance evidence missing.');
                    }
                    return false;
                }
                if ($event->state !== 'committed_pending_proof'
                    || $event->epoch_after === null
                    || $event->session_version_after === null
                    || (int) $event->epoch_after <= (int) $event->epoch_before
                    || (int) $event->session_version_after <= (int) $event->session_version_before) {
                    throw new AuthorizationException('Original revocation lacks committed monotonic generation.');
                }

                $employee = DB::table('employees')->where('id', $event->employee_master_id)
                    ->lockForUpdate()->first();
                $account = DB::table('users')->where('id', $event->account_user_id)
                    ->lockForUpdate()->first();
                $epoch = DB::table('kfos_account_security_epochs')
                    ->where('user_id', $event->account_user_id)->lockForUpdate()->first();
                $reference = (string) $event->event_reference;
                $same = $employee !== null && $account !== null && $epoch !== null
                    && (int) $account->employee_id === (int) $employee->id
                    && (int) $event->account_user_id === (int) $account->id
                    && (bool) $epoch->revocation_pending
                    && (string) $epoch->original_hr_event_reference === $reference
                    && (int) $epoch->epoch === (int) $event->epoch_after
                    && (int) $account->session_version === (int) $event->session_version_after;
                if (! $same) {
                    throw new AuthorizationException('Original barrier identity or generation changed.');
                }
                if (DB::table('kfos_original_hr_revocation_events')
                    ->where('account_user_id', $account->id)
                    ->where('id', '>', $event->id)->exists()) {
                    throw new AuthorizationException('Newer original revocation event prevents stale clearance.');
                }
                if ($this->authorization->isSystemAdministrator(User::findOrFail($account->id))) {
                    throw new AuthorizationException('Ordinary-account revocation cannot clear administrator state.');
                }
                // A still-live grant issued at/after the advanced generation
                // could regain access when the barrier is cleared. Older grants
                // may remain physically stored ONLY if the independent provider
                // proves their permanent server-side rejection (CDR-0693/0702).
                if (DB::table('kfos_remembered_devices')->where('user_id', $account->id)
                    ->whereNull('revoked_at')
                    ->where(function ($q) use ($event): void {
                        $q->whereNull('security_epoch_at_issue')
                            ->orWhere('security_epoch_at_issue', '>=', (int) $event->epoch_after)
                            ->orWhere('session_version_at_issue', '>=', (int) $event->session_version_after);
                    })->exists()) {
                    throw new AuthorizationException('Potentially valid remembered credential remains.');
                }
                $this->requireSourceAudit((int) $account->id, $reference,
                    'kfos_original_hr_barrier_prepared');
                $this->requireSourceAudit((int) $account->id, $reference,
                    'kfos_original_hr_employment_inactivated');

                // Deliberately no default provider. The actual integration must
                // verify directly from independently trusted durable sources AT
                // this locked clearance transaction (not a caller-supplied flag).
                if (! app()->bound(KfosRevocationClearanceEvidenceProvider::class)) {
                    throw new AuthorizationException('Independent revocation proof provider unavailable.');
                }
                $original = [
                    'original_event_id' => (int) $event->id,
                    'event_reference' => $reference,
                    'account_user_id' => (int) $account->id,
                    'employee_master_id' => (int) $employee->id,
                    'epoch_before' => (int) $event->epoch_before,
                    'epoch_after' => (int) $event->epoch_after,
                    'session_version_before' => (int) $event->session_version_before,
                    'session_version_after' => (int) $event->session_version_after,
                ];
                $proof = app(KfosRevocationClearanceEvidenceProvider::class)->verify($original);
                if (! is_array($proof) || ! isset($proof['proof_reference'])
                    || ! is_string($proof['proof_reference'])
                    || preg_match('/^[A-Za-z0-9][A-Za-z0-9._:-]{7,119}$/D',
                        $proof['proof_reference']) !== 1) {
                    throw new AuthorizationException('Independent original proof unavailable.');
                }
                foreach (['verified_original_event_source',
                    'verified_durable_epoch_readback',
                    'permanent_pre_event_session_rejection',
                    'permanent_pre_event_remember_rejection',
                    'verified_immutable_audit_persistence',
                    'verified_no_newer_event_at_commit'] as $required) {
                    if (($proof[$required] ?? null) !== true) {
                        throw new AuthorizationException('Original revocation proof incomplete.');
                    }
                }
                foreach ($original as $key => $expected) {
                    if (! array_key_exists($key, $proof) || $proof[$key] !== $expected) {
                        throw new AuthorizationException('Independent proof identity/version mismatch.');
                    }
                }

                $moment = now();
                $cleared = DB::table('kfos_account_security_epochs')
                    ->where('user_id', $account->id)
                    ->where('epoch', (int) $event->epoch_after)
                    ->where('revocation_pending', true)
                    ->where('original_hr_event_reference', $reference)
                    ->update([
                        'revocation_pending' => false,
                        'barrier_cleared_at' => $moment,
                        'updated_at' => $moment,
                    ]);
                if ($cleared !== 1) {
                    throw new AuthorizationException('Original barrier compare-and-swap failed.');
                }
                $eventChanged = DB::table('kfos_original_hr_revocation_events')
                    ->where('id', $event->id)
                    ->where('state', 'committed_pending_proof')
                    ->where('epoch_after', (int) $event->epoch_after)
                    ->where('session_version_after', (int) $event->session_version_after)
                    ->update(['state' => 'cleared', 'updated_at' => $moment]);
                if ($eventChanged !== 1) {
                    throw new AuthorizationException('Original event compare-and-swap failed.');
                }
                DB::table('kfos_hr_revocation_clearance_evidence')->insert([
                    'original_event_id' => (int) $event->id,
                    'account_user_id' => (int) $account->id,
                    'employee_master_id' => (int) $employee->id,
                    'verified_by_user_id' => (int) $actor->id,
                    'proof_reference' => $proof['proof_reference'],
                    'epoch_verified' => (int) $event->epoch_after,
                    'session_version_verified' => (int) $event->session_version_after,
                    'verified_at' => $moment,
                    'created_at' => $moment,
                ]);
                DB::table('security_audit_logs')->insert([
                    'actor_user_id' => (int) $actor->id,
                    'target_user_id' => (int) $account->id,
                    'event_type' => 'kfos_original_hr_barrier_cleared',
                    'result' => 'success',
                    'details' => json_encode([
                        'original_event_reference' => $reference,
                        'original_event_id' => (int) $event->id,
                        'employee_master_id' => (int) $employee->id,
                        'epoch_verified' => (int) $event->epoch_after,
                        'session_version_verified' => (int) $event->session_version_after,
                        'proof_reference' => $proof['proof_reference'],
                        'before' => 'pending', 'after' => 'cleared',
                        'physical_session_deletion_completed' => false,
                    ], JSON_THROW_ON_ERROR),
                    'is_shared_dev_identity' => false,
                    'created_at' => $moment,
                ]);
                // Readback is inside the transaction, then commit must succeed.
                $actualEpoch = DB::table('kfos_account_security_epochs')
                    ->where('user_id', $account->id)->first();
                if ($actualEpoch === null || (bool) $actualEpoch->revocation_pending
                    || (int) $actualEpoch->epoch !== (int) $event->epoch_after
                    || ! DB::table('kfos_hr_revocation_clearance_evidence')
                        ->where('original_event_id', $event->id)->exists()) {
                    throw new AuthorizationException('Verified clearance readback failed.');
                }
                return true;
            }, 3);
        } catch (AuthorizationException $denied) {
            // Attempt a *separate truthful* failure audit only when the actor
            // was already independently verified. Failure of audit storage
            // never turns a denied clearance into a successful clearance.
            if ($verifiedActor) {
                try {
                    DB::table('security_audit_logs')->insert([
                        'actor_user_id' => (int) $actor->id,
                        'target_user_id' => $safeTargetId,
                        'event_type' => 'kfos_original_hr_barrier_clearance_denied',
                        'result' => 'failed',
                        'details' => json_encode([
                            'original_event_id' => $originalEventId,
                            'reason' => 'clearance_preconditions_or_proof_unverified',
                        ], JSON_THROW_ON_ERROR),
                        'is_shared_dev_identity' => false,
                        'created_at' => now(),
                    ]);
                } catch (Throwable $auditUnavailable) {
                    // Do not fabricate persistence. Barricade remains pending.
                }
            }
            throw $denied;
        }
    }
}
