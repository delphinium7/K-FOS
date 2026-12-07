<?php

namespace App\Console\Commands;

use App\Contracts\Security\KfosAdminRecoveryDelivery;
use App\Contracts\Security\KfosCompanyRecoveryEmailPolicy;
use App\Contracts\Security\KfosMandatoryAuditPathEvidence;
use App\Contracts\Security\KfosProtectedRecordSource;
use Illuminate\Console\Command;
use Illuminate\Support\Facades\Schema;
use Throwable;

/** Read-only readiness. Executing this command NEVER approves any release. */
final class KfosSteps12To15Readiness extends Command
{
    protected $signature = 'kfos:security:steps12-15-readiness {--json : Print JSON report}';
    protected $description = 'Read-only Step 12–15 security foundation readiness and release blockers';

    public function handle(): int
    {
        $checks = [
            'step12_13_recovery_core' => config('kfos_steps12_15.recovery_core_enabled', false) ? 'EXPLICIT_TEST_OPT_IN' : 'OFF_BY_DEFAULT',
            'step14_audit_path_gate' => config('kfos_steps12_15.audit_path_gate_enabled', false) ? 'EXPLICIT_TEST_OPT_IN' : 'OFF_BY_DEFAULT',
            'step15_protected_change_gate' => config('kfos_steps12_15.protected_change_gate_enabled', false) ? 'EXPLICIT_TEST_OPT_IN' : 'OFF_BY_DEFAULT',
            'approved_company_email_policy' => app()->bound(KfosCompanyRecoveryEmailPolicy::class) ? 'BOUND_REVIEW_REQUIRED' : 'NOT_BOUND',
            'independently_tested_company_mailer' => app()->bound(KfosAdminRecoveryDelivery::class) ? 'BOUND_REVIEW_REQUIRED' : 'NOT_BOUND',
            'real_email_verification_and_reset_routes' => 'NOT_MOUNTED',
            'AUTH_103_104_actual_voluntary_password_change_integration' => 'NOT_CONNECTED',
            'AUTH_088_physical_server_session_deletion' => 'NOT_PROVEN',
            'AUTH_092_verified_delivery_and_end_to_end_mailbox_test' => 'NOT_PROVEN',
            'mandatory_SO_Production_audit_source' => app()->bound(KfosMandatoryAuditPathEvidence::class) ? 'BOUND_REVIEW_REQUIRED' : 'NOT_BOUND',
            'actual_SO_Production_record_writer' => app()->bound(KfosProtectedRecordSource::class) ? 'BOUND_REVIEW_REQUIRED' : 'NOT_CONNECTED',
            'actual_business_status_change_and_transaction_audit' => 'NOT_CONNECTED',
            'independently_verified_audit_fallback_and_pending_reconciliation' => 'NOT_PROVEN',
            'production_release_approved' => 'NO',
        ];
        try {
            $checks['recovery_challenge_table'] = Schema::hasTable('kfos_admin_recovery_challenges') ? 'PRESENT' : 'MISSING';
            $checks['audit_recovery_receipts'] = Schema::hasTable('kfos_audit_path_recovery_receipts') ? 'PRESENT' : 'MISSING';
        } catch (Throwable $e) {
            $checks['recovery_challenge_table'] = 'UNAVAILABLE';
            $checks['audit_recovery_receipts'] = 'UNAVAILABLE';
        }
        $report = ['steps' => [12, 13, 14, 15], 'result' => 'NOT_READY',
            'production_release_approved' => false,
            'checked_at_utc' => now('UTC')->toIso8601String(), 'checks' => $checks];
        if ($this->option('json')) {
            $this->line(json_encode($report, JSON_PRETTY_PRINT | JSON_THROW_ON_ERROR));
        } else {
            $this->line('STEPS 12–15 SECURITY READINESS: NOT READY FOR RELEASE');
            foreach ($checks as $key => $status) { $this->line($key.': '.$status); }
        }
        return self::SUCCESS;
    }
}
