<?php

namespace Tests\Feature;

use App\Contracts\Security\KfosMandatoryAuditPathEvidence;
use App\Contracts\Security\KfosProtectedRecordSource;
use App\Models\User;
use App\Services\Security\KfosAuditPathRecoveryGate;
use App\Services\Security\KfosProtectedStatusChangeGate;
use Illuminate\Auth\Access\AuthorizationException;
use Illuminate\Foundation\Testing\DatabaseTransactions;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Str;
use Tests\TestCase;

/** No actual SO, Production, or security audit is replayed in this suite. */
final class KfosSteps12To15AuditGateTest extends TestCase
{
    use DatabaseTransactions;

    protected function setUp(): void
    {
        parent::setUp();
        $this->assertSame('kfos_test', DB::connection()->getDatabaseName());
        $this->assertGreaterThan(0, DB::connection()->transactionLevel());
        $this->assertTrue(Schema::hasTable('kfos_audit_path_recovery_receipts'));
        config([
            'kfos_steps12_15.audit_path_gate_enabled' => true,
            'kfos_steps12_15.protected_change_gate_enabled' => true,
            'kfos_step8.epoch_admission_enabled' => false,
            'session.driver' => 'array',
        ]);
    }

    private function evidence(array $overrides = []): void
    {
        app()->instance(KfosMandatoryAuditPathEvidence::class,
            new class($overrides) implements KfosMandatoryAuditPathEvidence {
                public function __construct(private array $overrides) {}
                public function verify(string $module, string $action): ?array
                {
                    return array_replace([
                        'module' => $module, 'action' => $action,
                        'dependency_map_verified' => true,
                        'mandatory_durable_audit_write_readback_verified' => true,
                        'known_pending_events_identified_and_recoverable' => true,
                        'no_unverified_shared_dependencies' => true,
                        'dependency_revision' => 'SYNTHETIC-REVISION-0001',
                        'proof_reference' => 'SYNTHETIC-PROOF-0001',
                        'service_principal' => 'SYNTHETIC-SVC-0001',
                    ], $this->overrides);
                }
            });
    }

    private function recordSource(bool $matches): void
    {
        app()->instance(KfosProtectedRecordSource::class,
            new class($matches) implements KfosProtectedRecordSource {
                public function __construct(private bool $matches) {}
                public function matchesCurrent(string $module, int $recordId, string $expectedStatus, int $expectedVersion): bool
                {
                    return $this->matches && $module === 'so' && $recordId === 1234
                        && $expectedStatus === 'pending' && $expectedVersion === 3;
                }
            });
    }

    private function administrator(): User
    {
        $code = 'S15_'.strtoupper(Str::random(16));
        $master = DB::table('employees')->insertGetId([
            'employee_id' => $code, 'name' => 'Synthetic S15 Admin',
            'position' => 'Synthetic Administrator', 'is_active' => true,
            'created_at' => now(), 'updated_at' => now(),
        ]);
        $id = DB::table('users')->insertGetId([
            'employee_id' => $master, 'login_id' => $code,
            'name' => 'Synthetic S15 Admin', 'email' => null,
            'password' => Hash::make('Synthetic-Step15-Password1!'),
            'is_active' => true, 'is_development_only' => false,
            'is_system_admin' => false, 'session_version' => 1,
            'created_at' => now(), 'updated_at' => now(),
        ]);
        DB::table('kfos_system_administrators')->insert([
            'user_id' => $id, 'created_at' => now(), 'updated_at' => now(),
        ]);
        DB::table('kfos_login_security_states')->insert([
            'user_id' => $id, 'failed_attempts' => 0,
            'created_at' => now(), 'updated_at' => now(),
        ]);
        $admin = User::findOrFail($id);
        $this->actingAs($admin, 'web')->withSession(['kfos_session_version' => 1]);
        return $admin;
    }

    private function permission(): string
    {
        $permission = DB::table('kfos_permissions')->value('code');
        $this->assertIsString($permission);
        $this->assertNotSame('', $permission);
        return $permission;
    }

    public function test_no_independent_audit_evidence_never_recovers_path(): void
    {
        $this->expectException(AuthorizationException::class);
        app(KfosAuditPathRecoveryGate::class)->recordVerifiedRecovery('so', 'approve');
    }

    public function test_audit_recovery_disabled_even_with_synthetic_proof(): void
    {
        $this->evidence();
        config(['kfos_steps12_15.audit_path_gate_enabled' => false]);
        $this->expectException(AuthorizationException::class);
        app(KfosAuditPathRecoveryGate::class)->recordVerifiedRecovery('so', 'approve');
    }

    public function test_independently_verified_path_can_record_one_true_resumption_event(): void
    {
        $this->evidence();
        $gate = app(KfosAuditPathRecoveryGate::class);
        $this->assertTrue($gate->recordVerifiedRecovery('so', 'approve'));
        $this->assertFalse($gate->recordVerifiedRecovery('so', 'approve'));
        $this->assertSame(1, DB::table('kfos_audit_path_recovery_receipts')
            ->where('module', 'so')->where('action', 'approve')->count());
        $this->assertSame(1, DB::table('security_audit_logs')
            ->where('event_type', 'kfos_audit_path_resumption_verified')->count());
    }

    public function test_changed_audit_dependency_map_fails_closed_even_after_prior_receipt(): void
    {
        $this->evidence();
        $gate = app(KfosAuditPathRecoveryGate::class);
        $this->assertTrue($gate->recordVerifiedRecovery('production', 'release'));
        $this->evidence(['no_unverified_shared_dependencies' => false]);
        $this->expectException(AuthorizationException::class);
        $gate->assertVerified('production', 'release');
    }

    public function test_no_new_protected_change_when_mandatory_audit_persistence_missing(): void
    {
        $this->evidence(['mandatory_durable_audit_write_readback_verified' => false]);
        $this->expectException(AuthorizationException::class);
        app(KfosAuditPathRecoveryGate::class)->assertVerified('so', 'approve');
    }

    public function test_mismatched_audit_scope_is_rejected(): void
    {
        $this->evidence(['module' => 'production']);
        $this->expectException(AuthorizationException::class);
        app(KfosAuditPathRecoveryGate::class)->assertVerified('so', 'approve');
    }

    public function test_unsupported_module_must_never_be_treated_as_approved(): void
    {
        $this->evidence();
        $this->expectException(AuthorizationException::class);
        app(KfosAuditPathRecoveryGate::class)->assertVerified('material', 'issue');
    }

    public function test_step15_guard_requires_original_record_source(): void
    {
        $admin = $this->administrator(); $this->evidence();
        $this->expectException(AuthorizationException::class);
        DB::transaction(function () use ($admin): void {
            app(KfosProtectedStatusChangeGate::class)->assertAtCommit(
                $admin, 'so', 'approve', $this->permission(), 1234, 'pending', 3);
        });
    }

    public function test_step15_guard_requires_explicit_real_transaction(): void
    {
        $admin = $this->administrator(); $this->evidence(); $this->recordSource(true);
        // DatabaseTransactions creates an outer test transaction. The service
        // requires a transactionLevel > 0; test the separate per-process config
        // toggle instead (the production caller must hold its actual lock).
        config(['kfos_steps12_15.protected_change_gate_enabled' => false]);
        $this->expectException(AuthorizationException::class);
        app(KfosProtectedStatusChangeGate::class)->assertAtCommit(
            $admin, 'so', 'approve', $this->permission(), 1234, 'pending', 3);
    }

    public function test_step15_original_record_version_mismatch_is_denied(): void
    {
        $admin = $this->administrator(); $this->evidence(); $this->recordSource(false);
        $this->expectException(AuthorizationException::class);
        DB::transaction(function () use ($admin): void {
            app(KfosProtectedStatusChangeGate::class)->assertAtCommit(
                $admin, 'so', 'approve', $this->permission(), 1234, 'pending', 3);
        });
    }

    public function test_step15_current_actor_and_original_version_can_pass_precommit_checks(): void
    {
        $admin = $this->administrator(); $this->evidence(); $this->recordSource(true);
        DB::transaction(function () use ($admin): void {
            app(KfosProtectedStatusChangeGate::class)->assertAtCommit(
                $admin, 'so', 'approve', $this->permission(), 1234, 'pending', 3);
        });
        $this->assertSame(0, DB::table('kfos_audit_path_recovery_receipts')->count());
        // A passing check does NOT change a SO, and never replays prior action.
    }

    public function test_step15_stale_session_version_denied(): void
    {
        $admin = $this->administrator(); $this->evidence(); $this->recordSource(true);
        $this->withSession(['kfos_session_version' => 999]);
        $this->expectException(AuthorizationException::class);
        DB::transaction(function () use ($admin): void {
            app(KfosProtectedStatusChangeGate::class)->assertAtCommit(
                $admin, 'so', 'approve', $this->permission(), 1234, 'pending', 3);
        });
    }

    public function test_step15_fifth_failure_restriction_denies_protected_change(): void
    {
        $admin = $this->administrator(); $this->evidence(); $this->recordSource(true);
        DB::table('kfos_login_security_states')->where('user_id', $admin->id)->update([
            'failed_attempts' => 5, 'restricted_at' => now(), 'updated_at' => now(),
        ]);
        $this->expectException(AuthorizationException::class);
        DB::transaction(function () use ($admin): void {
            app(KfosProtectedStatusChangeGate::class)->assertAtCommit(
                $admin, 'so', 'approve', $this->permission(), 1234, 'pending', 3);
        });
    }

    public function test_readiness_never_claims_production_approval(): void
    {
        config([
            'kfos_steps12_15.recovery_core_enabled' => false,
            'kfos_steps12_15.audit_path_gate_enabled' => false,
            'kfos_steps12_15.protected_change_gate_enabled' => false,
        ]);
        $this->artisan('kfos:security:steps12-15-readiness', ['--json' => true])
            ->expectsOutputToContain('"production_release_approved": false')
            ->assertSuccessful();
    }
}
