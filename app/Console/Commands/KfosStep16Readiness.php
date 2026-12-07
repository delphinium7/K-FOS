<?php

namespace App\Console\Commands;

use App\Contracts\Security\KfosAdminRecoveryDelivery;
use App\Contracts\Security\KfosCompanyRecoveryEmailPolicy;
use App\Contracts\Security\KfosMandatoryAuditPathEvidence;
use App\Contracts\Security\KfosProtectedRecordSource;
use Illuminate\Console\Command;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\Schema;
use Throwable;

/** Read-only: development contract coverage, NOT live end-to-end readiness. */
final class KfosStep16Readiness extends Command
{
    protected $signature = 'kfos:security:step16-readiness {--json : JSON status}';
    protected $description = 'Read-only Step 16 HTTP/UI/backend integration inventory';

    public function handle(): int
    {
        $checks = [
            'synthetic_http_contract' => config('kfos_step16.synthetic_http_contract_enabled', false) ? 'TEST_OPT_IN_ONLY' : 'OFF_BY_DEFAULT',
            'test_routes_publicly_mounted' => collect(Route::getRoutes()->getRoutes())
                ->contains(fn ($r) => str_starts_with($r->uri(), '__kfos_step16_test_contract'))
                ? 'PRESENT_REVIEW_REQUIRED' : 'NOT_MOUNTED',
            'company_email_policy' => app()->bound(KfosCompanyRecoveryEmailPolicy::class) ? 'BOUND_REVIEW_REQUIRED' : 'NOT_BOUND',
            'real_company_mailer' => app()->bound(KfosAdminRecoveryDelivery::class) ? 'BOUND_REVIEW_REQUIRED' : 'NOT_BOUND',
            'live_email_verification_http_routes' => 'NOT_IMPLEMENTED',
            'real_inbox_delivery_and_verified_link_click' => 'NOT_VALIDATED',
            'real_admin_reset_html_ui_and_csrf_browser_test' => 'NOT_VALIDATED',
            'AUTH_103_104_actual_voluntary_password_change_connection' => 'NOT_CONNECTED',
            'AUTH_088_all_physical_server_session_deletion' => 'NOT_PROVEN',
            'source_backed_audit_dependency_adapter' => app()->bound(KfosMandatoryAuditPathEvidence::class) ? 'BOUND_REVIEW_REQUIRED' : 'NOT_BOUND',
            'SO_Production_original_record_adapter' => app()->bound(KfosProtectedRecordSource::class) ? 'BOUND_REVIEW_REQUIRED' : 'NOT_BOUND',
            'actual_SO_Production_business_writer_and_audit_at_commit' => 'NOT_CONNECTED',
            'original_Figma_AUTH_01_AUTH_04_Security_UI' => 'REVIEWED_EXTERNALLY_NOT_RUNTIME_CONNECTED',
            'production_release_approved' => 'NO',
        ];
        foreach (['kfos_admin_recovery_challenges', 'kfos_audit_path_recovery_receipts', 'kfos_admin_recovery_contacts'] as $table) {
            try { $checks['table_'.$table] = Schema::hasTable($table) ? 'PRESENT' : 'MISSING'; }
            catch (Throwable $e) { $checks['table_'.$table] = 'UNAVAILABLE'; }
        }
        $report = [
            'step' => 16,
            'result' => 'LOCAL_HTTP_CONTRACT_ONLY',
            'production_release_approved' => false,
            'checked_at_utc' => now('UTC')->toIso8601String(),
            'checks' => $checks,
        ];
        if ($this->option('json')) {
            $this->line(json_encode($report, JSON_PRETTY_PRINT | JSON_THROW_ON_ERROR));
        } else {
            $this->line('STEP 16 FULL END-TO-END INTEGRATION: NOT READY');
            foreach ($checks as $key => $value) { $this->line($key.': '.$value); }
        }
        return self::SUCCESS;
    }
}
