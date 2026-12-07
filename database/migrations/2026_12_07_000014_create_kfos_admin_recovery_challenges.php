<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

/** Applied by runner ONLY to kfos_test, not to kfos_dev/production. */
return new class extends Migration {
    public function up(): void
    {
        Schema::create('kfos_admin_recovery_challenges', static function (Blueprint $table): void {
            $table->id();
            $table->foreignId('user_id')->constrained('users')->restrictOnDelete();
            $table->string('purpose', 32); // verify_email | reset_password
            $table->string('destination_email', 254);
            $table->char('token_digest', 64)->unique();
            $table->timestampTz('issued_at');
            $table->timestampTz('expires_at');
            $table->timestampTz('consumed_at')->nullable();
            $table->timestampTz('invalidated_at')->nullable();
            $table->timestampTz('created_at');
            $table->index(['user_id', 'purpose', 'issued_at'], 'kfos_admin_recovery_latest_idx');
            $table->index(['user_id', 'purpose', 'invalidated_at'], 'kfos_admin_recovery_active_idx');
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('kfos_admin_recovery_challenges');
    }
};
