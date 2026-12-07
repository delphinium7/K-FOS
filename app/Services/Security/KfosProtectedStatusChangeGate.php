<?php

namespace App\Services\Security;

use App\Contracts\Security\KfosProtectedRecordSource;
use App\Models\User;
use Illuminate\Auth\Access\AuthorizationException;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\DB;

/**
 * STEP 15 — fail-closed commit-time admission precondition ONLY.
 * Must be called from the authorized business writer IN its actual transaction
 * while the original record lock is held until mutation + audits COMMIT.
 * No actual SO/Production writer/route is connected in this package.
 */
final class KfosProtectedStatusChangeGate
{
    public function __construct(
        private KfosAuthorization $authorization,
        private KfosAuditPathRecoveryGate $auditPath
    ) {}

    public function assertAtCommit(
        User $actor, string $module, string $action, string $permissionCode,
        int $recordId, string $expectedStatus, int $expectedVersion
    ): void {
        if (config('kfos_steps12_15.protected_change_gate_enabled', false) !== true
            || DB::transactionLevel() < 1 || $recordId < 1 || $expectedVersion < 1
            || $permissionCode === '' || $expectedStatus === ''
            || ! app()->bound(KfosProtectedRecordSource::class)) {
            throw new AuthorizationException('SO/Production commit protection unavailable.');
        }
        DB::select('SELECT pg_advisory_xact_lock(?, ?)', [20261111, 5]);
        $original = DB::table('users as u')
            ->join('employees as e', 'e.id', '=', 'u.employee_id')
            ->join('kfos_login_security_states as s', 's.user_id', '=', 'u.id')
            ->leftJoin('kfos_account_security_epochs as x', 'x.user_id', '=', 'u.id')
            ->where('u.id', $actor->getKey())
            ->first(['u.id', 'u.is_active', 'u.is_development_only', 'u.session_version',
                'e.is_active as employment_active', 's.restricted_at', 'x.epoch',
                'x.revocation_pending']);
        if ($original === null || Auth::guard('web')->id() === null
            || (int) Auth::guard('web')->id() !== (int) $actor->getKey()
            || ! (bool) $original->is_active || (bool) $original->is_development_only
            || $original->restricted_at !== null
            || (int) session()->get('kfos_session_version', -1) !== (int) $original->session_version
            || (! (bool) $original->employment_active
                && ! $this->authorization->isSystemAdministrator($actor))
            || ! $this->authorization->allows($actor, $permissionCode)) {
            throw new AuthorizationException('Original actor security eligibility changed.');
        }
        if (config('kfos_step8.epoch_admission_enabled', false)) {
            if ($original->epoch === null || (bool) $original->revocation_pending
                || (int) session()->get('kfos_security_epoch', -1) !== (int) $original->epoch) {
                throw new AuthorizationException('Original session epoch or revocation barrier changed.');
            }
        }
        $this->auditPath->assertVerified($module, $action);
        // The real SO/Production model must be looked up by stable original ID,
        // transactionally locked and checked by the trusted source adapter.
        if (! app(KfosProtectedRecordSource::class)->matchesCurrent(
            $module, $recordId, $expectedStatus, $expectedVersion)) {
            throw new AuthorizationException('Original business record is stale or unverifiable.');
        }
        // No mutation follows here; the business writer must still commit its
        // change and mandatory immutable business/security audit atomically.
    }
}
