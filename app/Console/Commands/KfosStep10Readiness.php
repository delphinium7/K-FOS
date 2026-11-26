<?php

namespace App\Console\Commands;

use App\Contracts\Security\KfosRevocationClearanceEvidenceProvider;
use Illuminate\Console\Command;
use Illuminate\Support\Facades\Schema;
use Throwable;

/** Read-only readiness inventory; never grants clearance or deployment approval. */
final class KfosStep10Readiness extends Command
{
    protected $signature = 'kfos:security:step10-readiness {--json : Print JSON readiness report}';
    protected $description = 'Read-only Step 10 revocation-clearance readiness inventory';

    public function handle(): int
    {
        $checks = [
            'clearance_activation' => config('kfos_step10.barrier_clearance_enabled', false)
                ? 'EXPLICIT_TEST_OPT_IN_ONLY' : 'OFF_BY_DEFAULT',
            'independent_authorized_proof_provider' =>
                app()->bound(KfosRevocationClearanceEvidenceProvider::class)
                    ? 'BOUND_REQUIRES_SOURCE_AND_AUTHORITY_REVIEW' : 'NOT_BOUND_FAIL_CLOSED',
            'actual_original_HR_event_source_verified' => 'NOT_INTEGRATED',
            'all_protected_session_paths_epoch_gated' => 'NOT_PROVEN',
            'physical_session_deletion_and_retry' => 'NOT_INTEGRATED',
            'mandatory_audit_recovery_and_outage_controls' => 'NOT_INTEGRATED',
            'AUTH_086_099_admin_email_recovery' => 'NOT_IMPLEMENTED',
            'production_release_approved' => 'NO',
        ];
        try {
            $checks['epoch_table'] = Schema::hasTable('kfos_account_security_epochs')
                ? 'PRESENT' : 'MISSING';
            $checks['hr_revocation_event_table'] = Schema::hasTable('kfos_original_hr_revocation_events')
                ? 'PRESENT' : 'MISSING';
            $checks['clearance_evidence_table'] = Schema::hasTable('kfos_hr_revocation_clearance_evidence')
                ? 'PRESENT' : 'MISSING';
        } catch (Throwable $ignored) {
            $checks['epoch_table'] = 'UNAVAILABLE';
            $checks['hr_revocation_event_table'] = 'UNAVAILABLE';
            $checks['clearance_evidence_table'] = 'UNAVAILABLE';
        }
        $report = [
            'step' => 10,
            'result' => 'NOT_READY',
            'production_release_approved' => false,
            'checked_at_utc' => now('UTC')->toIso8601String(),
            'checks' => $checks,
        ];
        if ($this->option('json')) {
            $this->line(json_encode($report, JSON_PRETTY_PRINT | JSON_THROW_ON_ERROR));
        } else {
            $this->line('STEP 10 PRODUCTION SECURITY: NOT READY');
            foreach ($checks as $key => $value) {
                $this->line($key.': '.$value);
            }
        }
        return self::SUCCESS;
    }
}
