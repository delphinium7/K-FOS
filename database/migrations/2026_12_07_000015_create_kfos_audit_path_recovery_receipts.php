<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

/** Step 14 audit recovery RECEIPTS, not a substitute/fallback for mandatory audits. */
return new class extends Migration {
    public function up(): void
    {
        Schema::create('kfos_audit_path_recovery_receipts', static function (Blueprint $table): void {
            $table->id();
            $table->string('module', 20);
            $table->string('action', 80);
            $table->string('dependency_revision', 120);
            $table->string('proof_reference', 120);
            $table->string('service_principal', 120);
            $table->timestampTz('recorded_at');
            $table->timestampTz('created_at');
            $table->unique(['module', 'action', 'dependency_revision'], 'kfos_audit_scope_revision_unique');
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('kfos_audit_path_recovery_receipts');
    }
};
