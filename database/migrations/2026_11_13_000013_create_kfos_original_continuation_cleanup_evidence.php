<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

/** Step 11 durable original continuation issue / retry evidence; local kfos_test only. */
return new class extends Migration {
    public function up(): void
    {
        Schema::create('kfos_hr_continuation_cleanup_issues', static function (Blueprint $table): void {
            $table->id();
            $table->foreignId('original_event_id')->constrained('kfos_original_hr_revocation_events')->restrictOnDelete();
            $table->foreignId('account_user_id')->constrained('users')->restrictOnDelete();
            $table->foreignId('employee_master_id')->constrained('employees')->restrictOnDelete();
            $table->string('continuation_kind', 20); // session | remember
            $table->string('safe_issue_reference', 100); // non-secret independently verified opaque identifier
            $table->string('source_proof_reference', 120);
            $table->string('state', 24); // unresolved | resolved
            $table->unsignedInteger('completed_failed_retries')->default(0);
            $table->timestampTz('initial_failure_at');
            $table->timestampTz('resolved_at')->nullable();
            $table->timestampsTz();
            $table->unique(['original_event_id', 'continuation_kind', 'safe_issue_reference'], 'kfos_hr_cleanup_issue_uniq');
        });
        Schema::create('kfos_hr_continuation_cleanup_attempts', static function (Blueprint $table): void {
            $table->id();
            $table->foreignId('issue_id')->constrained('kfos_hr_continuation_cleanup_issues')->restrictOnDelete();
            $table->string('attempt_reference', 100)->unique(); // distinct verified actual completed retry
            $table->string('outcome', 24); // failed | resolved
            $table->string('source_proof_reference', 120);
            $table->foreignId('verified_by_user_id')->constrained('users')->restrictOnDelete();
            $table->timestampTz('observed_at');
            $table->timestampTz('created_at');
            $table->index(['issue_id', 'observed_at'], 'kfos_hr_cleanup_attempt_idx');
        });
    }
    public function down(): void
    {
        Schema::dropIfExists('kfos_hr_continuation_cleanup_attempts');
        Schema::dropIfExists('kfos_hr_continuation_cleanup_issues');
    }
};
