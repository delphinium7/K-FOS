<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

/** Test-only Step 10 ledger until independently verified release approval. */
return new class extends Migration {
    public function up(): void
    {
        Schema::create('kfos_hr_revocation_clearance_evidence', static function (Blueprint $table): void {
            $table->id();
            $table->foreignId('original_event_id')->unique()
                ->constrained('kfos_original_hr_revocation_events')->restrictOnDelete();
            $table->foreignId('account_user_id')->constrained('users')->restrictOnDelete();
            $table->foreignId('employee_master_id')->constrained('employees')->restrictOnDelete();
            $table->foreignId('verified_by_user_id')->constrained('users')->restrictOnDelete();
            $table->string('proof_reference', 120)->unique();
            $table->unsignedBigInteger('epoch_verified');
            $table->unsignedBigInteger('session_version_verified');
            $table->timestampTz('verified_at');
            $table->timestampTz('created_at');
            $table->index(['account_user_id', 'verified_at'], 'kfos_clearance_by_account_idx');
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('kfos_hr_revocation_clearance_evidence');
    }
};
