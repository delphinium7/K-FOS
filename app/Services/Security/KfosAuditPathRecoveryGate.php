<?php

namespace App\Services\Security;

use App\Contracts\Security\KfosMandatoryAuditPathEvidence;
use Illuminate\Auth\Access\AuthorizationException;
use Illuminate\Support\Facades\DB;

/**
 * STEP 14 — path-scoped readback / recovery audit foundation. Never claims a
 * new fallback audit store exists; absent independent path evidence -> DENY.
 * Every check revalidates the *current* dependency map; a historical receipt
 * can NEVER authorize new status changes if dependencies later change.
 * No automatic replay of an earlier denied business approval.
 */
final class KfosAuditPathRecoveryGate
{
    public function assertVerified(string $module, string $action): array
    {
        if (config('kfos_steps12_15.audit_path_gate_enabled', false) !== true
            || ! in_array($module, ['so', 'production'], true)
            || preg_match('/^[a-z][a-z0-9._-]{1,79}$/D', $action) !== 1
            || ! app()->bound(KfosMandatoryAuditPathEvidence::class)) {
            throw new AuthorizationException('Protected audit path is unavailable.');
        }
        $proof = app(KfosMandatoryAuditPathEvidence::class)->verify($module, $action);
        if (! is_array($proof)
            || ($proof['module'] ?? null) !== $module
            || ($proof['action'] ?? null) !== $action
            || ($proof['dependency_map_verified'] ?? null) !== true
            || ($proof['mandatory_durable_audit_write_readback_verified'] ?? null) !== true
            || ($proof['known_pending_events_identified_and_recoverable'] ?? null) !== true
            || ($proof['no_unverified_shared_dependencies'] ?? null) !== true
            || ! is_string($proof['dependency_revision'] ?? null)
            || preg_match('/^[A-Za-z0-9][A-Za-z0-9._:-]{7,119}$/D', $proof['dependency_revision']) !== 1
            || ! is_string($proof['proof_reference'] ?? null)
            || preg_match('/^[A-Za-z0-9][A-Za-z0-9._:-]{7,119}$/D', $proof['proof_reference']) !== 1
            || ! is_string($proof['service_principal'] ?? null)
            || preg_match('/^[A-Za-z0-9][A-Za-z0-9._:-]{3,119}$/D', $proof['service_principal']) !== 1) {
            throw new AuthorizationException('Current mandatory audit persistence not proven.');
        }
        return $proof;
    }

    /** Conditional automatic technical resumption, no manual software approval.
     * Must operate within the SAME trusted transaction/audit destination.
     * A genuine storage failure aborts; it never produces a fake receipt.
     * Returns false for an already audited current revision.
     */
    public function recordVerifiedRecovery(string $module, string $action): bool
    {
        return DB::transaction(function () use ($module, $action): bool {
            DB::select('SELECT pg_advisory_xact_lock(?, ?)', [20261111, 5]);
            $proof = $this->assertVerified($module, $action);
            $existing = DB::table('kfos_audit_path_recovery_receipts')
                ->where('module', $module)->where('action', $action)
                ->where('dependency_revision', $proof['dependency_revision'])
                ->lockForUpdate()->first();
            if ($existing !== null) { return false; }
            $at = now();
            DB::table('kfos_audit_path_recovery_receipts')->insert([
                'module' => $module, 'action' => $action,
                'dependency_revision' => $proof['dependency_revision'],
                'proof_reference' => $proof['proof_reference'],
                'service_principal' => $proof['service_principal'],
                'recorded_at' => $at, 'created_at' => $at,
            ]);
            DB::table('security_audit_logs')->insert([
                'actor_user_id' => null, 'target_user_id' => null,
                'event_type' => 'kfos_audit_path_resumption_verified',
                'result' => 'success', 'details' => json_encode([
                    'module' => $module, 'action' => $action,
                    'dependency_revision' => $proof['dependency_revision'],
                    'proof_reference' => $proof['proof_reference'],
                    'service_principal' => $proof['service_principal'],
                    'pending_events' => 'distinct_and_idempotently_recoverable_not_assumed_settled',
                    'business_action_replayed' => false,
                ], JSON_THROW_ON_ERROR),
                'is_shared_dev_identity' => false, 'created_at' => $at,
            ]);
            return true;
        }, 3);
    }
}
