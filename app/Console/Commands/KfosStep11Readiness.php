<?php

namespace App\Console\Commands;

use App\Contracts\Security\KfosOriginalContinuationEvidence;
use App\Contracts\Security\KfosTrustedHrInactiveSource;
use Illuminate\Console\Command;
use Illuminate\Support\Facades\Schema;
use Throwable;

/** Pure read-only foundation inventory, never activation/release approval. */
final class KfosStep11Readiness extends Command
{
    protected $signature = 'kfos:security:step11-readiness {--json : Print JSON report}';
    protected $description = 'Step 11 source-verified HR and physical deletion evidence readiness';

    public function handle(): int
    {
        $checks = [
            'source_bridge' => config('kfos_step11.source_bridge_enabled', false) ? 'TEST_OPT_IN' : 'OFF_BY_DEFAULT',
            'physical_evidence_journal' => config('kfos_step11.physical_deletion_evidence_journal_enabled', false) ? 'TEST_OPT_IN' : 'OFF_BY_DEFAULT',
            'trusted_hr_event_adapter' => app()->bound(KfosTrustedHrInactiveSource::class) ? 'BOUND_REVIEW_REQUIRED' : 'NOT_BOUND',
            'physical_deletion_evidence_adapter' => app()->bound(KfosOriginalContinuationEvidence::class) ? 'BOUND_REVIEW_REQUIRED' : 'NOT_BOUND',
            'authorized_production_hr_writer' => 'NOT_INTEGRATED',
            'actual_physical_session_deletion_worker' => 'NOT_INTEGRATED',
            'durable_retry_scheduler_and_idempotent_worker' => 'NOT_INTEGRATED',
            'file_to_database_session_store_migration' => 'NOT_VERIFIED',
            'all_protected_routes_epoch_gate' => 'NOT_VERIFIED',
            'standalone_trusted_proof_for_barrier_clearance' => 'NOT_BOUND',
            'production_release_approved' => 'NO',
        ];
        try {
            $checks['issue_ledger_table'] = Schema::hasTable('kfos_hr_continuation_cleanup_issues') ? 'PRESENT' : 'MISSING';
            $checks['attempt_ledger_table'] = Schema::hasTable('kfos_hr_continuation_cleanup_attempts') ? 'PRESENT' : 'MISSING';
        } catch (Throwable $e) {
            $checks['issue_ledger_table'] = 'UNAVAILABLE';
            $checks['attempt_ledger_table'] = 'UNAVAILABLE';
        }
        $report = ['step' => 11, 'result' => 'NOT_READY',
            'production_release_approved' => false, 'checked_at_utc' => now('UTC')->toIso8601String(),
            'checks' => $checks];
        if ($this->option('json')) {
            $this->line(json_encode($report, JSON_PRETTY_PRINT | JSON_THROW_ON_ERROR));
        } else {
            $this->line('STEP 11 PRODUCTION SECURITY: NOT READY');
            foreach ($checks as $key => $value) { $this->line($key.': '.$value); }
        }
        return self::SUCCESS;
    }
}
