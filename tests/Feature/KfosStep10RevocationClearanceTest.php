<?php

namespace Tests\Feature;

use App\Contracts\Security\KfosRevocationClearanceEvidenceProvider;
use App\Models\User;
use App\Services\Security\KfosOriginalAccountEpochGate;
use App\Services\Security\KfosOriginalHrBarrierClearance;
use App\Services\Security\KfosOriginalHrRevocationCoordinator;
use Illuminate\Auth\Access\AuthorizationException;
use Illuminate\Foundation\Testing\DatabaseTransactions;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Str;
use Tests\TestCase;

/**
 * Only synthetic kfos_test identities. The proof provider below is a test fake,
 * NOT an independent production proof source or a release-ready adapter.
 */
final class KfosStep10RevocationClearanceTest extends TestCase
{
    use DatabaseTransactions;

    private const PASSWORD = 'Synthetic-Step10-Domain-Password-2026!';

    protected function setUp(): void
    {
        parent::setUp();
        $this->assertSame('kfos_test', DB::connection()->getDatabaseName());
        $this->assertGreaterThan(0, DB::connection()->transactionLevel());
        $this->assertTrue(Schema::hasTable('kfos_hr_revocation_clearance_evidence'));
        $this->assertTrue(Schema::hasTable('kfos_original_hr_revocation_events'));
        $this->assertTrue(Schema::hasTable('kfos_account_security_epochs'));
        app()->detectEnvironment(fn () => 'local');
        config([
            'session.driver' => 'array',
            'app.debug' => true,
            'kfos_step8.epoch_admission_enabled' => true,
            'kfos_step9.hr_revocation_coordinator_enabled' => true,
            'kfos_step10.barrier_clearance_enabled' => true,
        ]);
    }

    private function account(bool $admin = false, bool $employeeActive = true): User
    {
        $code = 'S10_'.strtoupper(Str::random(16));
        $employeePk = DB::table('employees')->insertGetId([
            'employee_id' => $code,
            'name' => 'Synthetic Step 10 '.$code,
            'position' => 'Synthetic Role',
            'is_active' => $employeeActive,
            'created_at' => now(), 'updated_at' => now(),
        ]);
        $userPk = DB::table('users')->insertGetId([
            'employee_id' => $employeePk,
            'login_id' => $code,
            'name' => 'Synthetic Step 10 '.$code,
            'email' => null,
            'password' => Hash::make(self::PASSWORD),
            'is_active' => true, 'is_development_only' => false,
            'is_system_admin' => false, 'session_version' => 1,
            'created_at' => now(), 'updated_at' => now(),
        ]);
        if ($admin) {
            DB::table('kfos_system_administrators')->insert([
                'user_id' => $userPk, 'created_at' => now(), 'updated_at' => now(),
            ]);
        }
        DB::table('kfos_account_security_epochs')->insert([
            'user_id' => $userPk, 'epoch' => 5,
            'revocation_pending' => false,
            'created_at' => now(), 'updated_at' => now(),
        ]);
        return User::findOrFail($userPk);
    }

    private function asAdmin(User $admin): void
    {
        $this->actingAs($admin, 'web')
            ->withSession(['kfos_session_version' => (int) $admin->session_version]);
    }

    /** @return array{0:User,1:User,2:int} */
    private function committed(bool $adminEmploymentActive = true): array
    {
        $admin = $this->account(true, $adminEmploymentActive);
        $ordinary = $this->account();
        $this->asAdmin($admin);
        $coordinator = app(KfosOriginalHrRevocationCoordinator::class);
        $reference = 'HR-S10-'.strtoupper(Str::random(17));
        $eventId = $coordinator->prepare($admin, (int) $ordinary->employee_id, $reference);
        $this->assertTrue($coordinator->commitInactive($admin, $eventId));
        return [$admin, $ordinary, $eventId];
    }

    /** A test fake: it echoes the exact expected original identities and flags. */
    private function bindSyntheticProof(array $overrides = []): void
    {
        app()->instance(KfosRevocationClearanceEvidenceProvider::class,
            new class($overrides) implements KfosRevocationClearanceEvidenceProvider {
                public function __construct(private array $overrides) {}
                public function verify(array $original): ?array
                {
                    $positive = [
                        'proof_reference' => 'S10-PROOF-'.strtoupper(Str::random(18)),
                        'verified_original_event_source' => true,
                        'verified_durable_epoch_readback' => true,
                        'permanent_pre_event_session_rejection' => true,
                        'permanent_pre_event_remember_rejection' => true,
                        'verified_immutable_audit_persistence' => true,
                        'verified_no_newer_event_at_commit' => true,
                    ];
                    return array_merge($original, $positive, $this->overrides);
                }
            });
    }

    private function clearance(): KfosOriginalHrBarrierClearance
    {
        return app(KfosOriginalHrBarrierClearance::class);
    }

    private function assertPending(User $ordinary, int $eventId): void
    {
        $this->assertDatabaseHas('kfos_account_security_epochs', [
            'user_id' => $ordinary->id, 'epoch' => 6, 'revocation_pending' => true,
        ]);
        $this->assertDatabaseHas('kfos_original_hr_revocation_events', [
            'id' => $eventId, 'state' => 'committed_pending_proof',
        ]);
        $this->assertDatabaseMissing('kfos_hr_revocation_clearance_evidence', [
            'original_event_id' => $eventId,
        ]);
    }

    public function test_disabled_by_default_even_with_fake_proof(): void
    {
        [$admin, $ordinary, $id] = $this->committed();
        $this->bindSyntheticProof();
        config(['kfos_step10.barrier_clearance_enabled' => false]);
        $this->expectException(AuthorizationException::class);
        try { $this->clearance()->clear($admin, $id); }
        finally { $this->assertPending($ordinary, $id); }
    }

    public function test_no_provider_is_fail_closed_even_when_opted_in(): void
    {
        [$admin, $ordinary, $id] = $this->committed();
        $this->expectException(AuthorizationException::class);
        try { $this->clearance()->clear($admin, $id); }
        finally { $this->assertPending($ordinary, $id); }
    }

    public function test_matching_independent_synthetic_proof_permits_atomic_conditional_clearance(): void
    {
        [$admin, $ordinary, $id] = $this->committed();
        $this->bindSyntheticProof();
        $this->assertTrue($this->clearance()->clear($admin, $id));
        $this->assertDatabaseHas('kfos_account_security_epochs', [
            'user_id' => $ordinary->id, 'epoch' => 6, 'revocation_pending' => false,
        ]);
        $this->assertDatabaseHas('kfos_original_hr_revocation_events', [
            'id' => $id, 'state' => 'cleared',
        ]);
        $this->assertDatabaseHas('kfos_hr_revocation_clearance_evidence', [
            'original_event_id' => $id, 'account_user_id' => $ordinary->id,
            'epoch_verified' => 6, 'session_version_verified' => 2,
            'verified_by_user_id' => $admin->id,
        ]);
        $this->assertDatabaseHas('security_audit_logs', [
            'target_user_id' => $ordinary->id,
            'event_type' => 'kfos_original_hr_barrier_cleared', 'result' => 'success',
        ]);
        $this->assertDatabaseHas('employees', [
            'id' => $ordinary->employee_id, 'is_active' => false,
        ]);
    }

    public function test_duplicate_clearance_is_idempotent_without_duplicate_audit(): void
    {
        [$admin, $ordinary, $id] = $this->committed();
        $this->bindSyntheticProof();
        $this->assertTrue($this->clearance()->clear($admin, $id));
        $this->assertFalse($this->clearance()->clear($admin, $id));
        $this->assertSame(1, DB::table('kfos_hr_revocation_clearance_evidence')
            ->where('original_event_id', $id)->count());
        $this->assertSame(1, DB::table('security_audit_logs')
            ->where('target_user_id', $ordinary->id)
            ->where('event_type', 'kfos_original_hr_barrier_cleared')->count());
    }

    public function test_clearing_does_not_restore_old_epoch_credentials_after_HR_correction(): void
    {
        [$admin, $ordinary, $id] = $this->committed();
        $this->bindSyntheticProof();
        $this->assertTrue($this->clearance()->clear($admin, $id));
        DB::table('employees')->where('id', $ordinary->employee_id)
            ->update(['is_active' => true, 'updated_at' => now()]);
        $gate = app(KfosOriginalAccountEpochGate::class);
        $this->assertFalse($gate->eligible($ordinary, 5, 1));
        $this->assertTrue($gate->eligible($ordinary, 6, 2));
    }

    public function test_a_prepared_not_committed_event_cannot_clear(): void
    {
        $admin = $this->account(true);
        $ordinary = $this->account();
        $this->asAdmin($admin);
        $id = app(KfosOriginalHrRevocationCoordinator::class)->prepare(
            $admin, (int) $ordinary->employee_id, 'HR-S10-'.strtoupper(Str::random(18)));
        $this->bindSyntheticProof();
        $this->expectException(AuthorizationException::class);
        try { $this->clearance()->clear($admin, $id); }
        finally {
            $this->assertDatabaseHas('kfos_account_security_epochs', [
                'user_id' => $ordinary->id, 'epoch' => 5, 'revocation_pending' => true,
            ]);
        }
    }

    public function test_stale_epoch_is_never_overwritten_by_old_clearance(): void
    {
        [$admin, $ordinary, $id] = $this->committed();
        $this->bindSyntheticProof();
        DB::table('kfos_account_security_epochs')->where('user_id', $ordinary->id)
            ->update(['epoch' => 7, 'updated_at' => now()]);
        $this->expectException(AuthorizationException::class);
        try { $this->clearance()->clear($admin, $id); }
        finally {
            $this->assertDatabaseHas('kfos_account_security_epochs', [
                'user_id' => $ordinary->id, 'epoch' => 7, 'revocation_pending' => true,
            ]);
        }
    }

    public function test_newer_original_event_fences_older_clearance(): void
    {
        [$admin, $ordinary, $id] = $this->committed();
        $this->bindSyntheticProof();
        DB::table('kfos_original_hr_revocation_events')->insert([
            'event_reference' => 'HR-S10-NEWER-'.strtoupper(Str::random(12)),
            'employee_master_id' => $ordinary->employee_id,
            'account_user_id' => $ordinary->id,
            'recorded_by_user_id' => $admin->id,
            'epoch_before' => 6, 'session_version_before' => 2,
            'state' => 'prepared', 'prepared_at' => now(),
            'created_at' => now(), 'updated_at' => now(),
        ]);
        $this->expectException(AuthorizationException::class);
        try { $this->clearance()->clear($admin, $id); }
        finally { $this->assertPending($ordinary, $id); }
    }

    public function test_unrevoked_remembered_device_fences_barrier_clearance(): void
    {
        [$admin, $ordinary, $id] = $this->committed();
        $this->bindSyntheticProof();
        DB::table('kfos_remembered_devices')->insert([
            'user_id' => $ordinary->id,
            'token_hash' => hash('sha256', 'synthetic-step10-test-no-secret'),
            'session_version_at_issue' => 2,
            'security_epoch_at_issue' => 6,
            'issued_at' => now(), 'expires_at' => now()->addDays(90),
            'revoked_at' => null, 'created_at' => now(), 'updated_at' => now(),
        ]);
        $this->expectException(AuthorizationException::class);
        try { $this->clearance()->clear($admin, $id); }
        finally { $this->assertPending($ordinary, $id); }
    }

    public function test_proven_old_generation_grant_cannot_revive_even_if_physically_present(): void
    {
        [$admin, $ordinary, $id] = $this->committed();
        // Simulates an old physically retained row. Its original generation
        // is permanently stale, and the independent TEST fake attests this.
        DB::table('kfos_remembered_devices')->insert([
            'user_id' => $ordinary->id,
            'token_hash' => hash('sha256', 'synthetic-step10-stale-old-grant'),
            'session_version_at_issue' => 1,
            'security_epoch_at_issue' => 5,
            'issued_at' => now()->subDay(), 'expires_at' => now()->addDays(89),
            'revoked_at' => null, 'created_at' => now(), 'updated_at' => now(),
        ]);
        $this->bindSyntheticProof();
        $this->assertTrue($this->clearance()->clear($admin, $id));
        DB::table('employees')->where('id', $ordinary->employee_id)
            ->update(['is_active' => true, 'updated_at' => now()]);
        $this->assertFalse(app(KfosOriginalAccountEpochGate::class)->eligible($ordinary, 5, 1));
        $this->assertTrue(app(KfosOriginalAccountEpochGate::class)->eligible($ordinary, 6, 2));
    }

    public function test_missing_prepared_source_audit_blocks_clearance(): void
    {
        [$admin, $ordinary, $id] = $this->committed();
        $this->bindSyntheticProof();
        DB::table('security_audit_logs')->where('target_user_id', $ordinary->id)
            ->where('event_type', 'kfos_original_hr_barrier_prepared')->delete();
        $this->expectException(AuthorizationException::class);
        try { $this->clearance()->clear($admin, $id); }
        finally { $this->assertPending($ordinary, $id); }
    }

    public function test_missing_committed_source_audit_blocks_clearance(): void
    {
        [$admin, $ordinary, $id] = $this->committed();
        $this->bindSyntheticProof();
        DB::table('security_audit_logs')->where('target_user_id', $ordinary->id)
            ->where('event_type', 'kfos_original_hr_employment_inactivated')->delete();
        $this->expectException(AuthorizationException::class);
        try { $this->clearance()->clear($admin, $id); }
        finally { $this->assertPending($ordinary, $id); }
    }

    public function test_incomplete_independent_proof_denies_clearance(): void
    {
        [$admin, $ordinary, $id] = $this->committed();
        $this->bindSyntheticProof(['permanent_pre_event_session_rejection' => false]);
        $this->expectException(AuthorizationException::class);
        try { $this->clearance()->clear($admin, $id); }
        finally { $this->assertPending($ordinary, $id); }
    }

    public function test_wrong_proof_account_identity_denies_clearance(): void
    {
        [$admin, $ordinary, $id] = $this->committed();
        $this->bindSyntheticProof(['account_user_id' => (int) $ordinary->id + 555]);
        $this->expectException(AuthorizationException::class);
        try { $this->clearance()->clear($admin, $id); }
        finally { $this->assertPending($ordinary, $id); }
    }

    public function test_wrong_proof_event_identity_denies_clearance(): void
    {
        [$admin, $ordinary, $id] = $this->committed();
        $this->bindSyntheticProof(['event_reference' => 'HR-S10-INCORRECT-EVENT']);
        $this->expectException(AuthorizationException::class);
        try { $this->clearance()->clear($admin, $id); }
        finally { $this->assertPending($ordinary, $id); }
    }

    public function test_wrong_proof_generation_denies_clearance(): void
    {
        [$admin, $ordinary, $id] = $this->committed();
        $this->bindSyntheticProof(['epoch_after' => 999]);
        $this->expectException(AuthorizationException::class);
        try { $this->clearance()->clear($admin, $id); }
        finally { $this->assertPending($ordinary, $id); }
    }

    public function test_invalid_proof_reference_does_not_enter_immutable_audit(): void
    {
        [$admin, $ordinary, $id] = $this->committed();
        $this->bindSyntheticProof(['proof_reference' => 'secret?&unsafe']);
        $this->expectException(AuthorizationException::class);
        try { $this->clearance()->clear($admin, $id); }
        finally { $this->assertPending($ordinary, $id); }
    }

    public function test_non_administrator_cannot_clear_another_account_barrier(): void
    {
        [$admin, $ordinary, $id] = $this->committed();
        $outsider = $this->account();
        $this->asAdmin($outsider);
        $this->bindSyntheticProof();
        $this->expectException(AuthorizationException::class);
        try { $this->clearance()->clear($outsider, $id); }
        finally { $this->assertPending($ordinary, $id); }
    }

    public function test_stale_admin_session_cannot_clear_barrier(): void
    {
        [$admin, $ordinary, $id] = $this->committed();
        $this->withSession(['kfos_session_version' => 999]);
        $this->bindSyntheticProof();
        $this->expectException(AuthorizationException::class);
        try { $this->clearance()->clear($admin, $id); }
        finally { $this->assertPending($ordinary, $id); }
    }

    public function test_genuine_sysadmin_with_inactive_employment_retains_narrow_authority(): void
    {
        [$admin, $ordinary, $id] = $this->committed(false);
        $this->bindSyntheticProof();
        $this->assertTrue($this->clearance()->clear($admin, $id));
        $this->assertDatabaseHas('employees', [
            'id' => $admin->employee_id, 'is_active' => false,
        ]);
        $this->assertDatabaseHas('employees', [
            'id' => $ordinary->employee_id, 'is_active' => false,
        ]);
    }

    public function test_failed_clearance_evidence_insert_rolls_back_epoch_and_audit(): void
    {
        [$admin, $ordinary, $id] = $this->committed();
        $this->bindSyntheticProof();
        DB::table('kfos_hr_revocation_clearance_evidence')->insert([
            'original_event_id' => $id,
            'account_user_id' => $ordinary->id,
            'employee_master_id' => $ordinary->employee_id,
            'verified_by_user_id' => $admin->id,
            'proof_reference' => 'S10-TEST-PREEXISTING-PROOF',
            'epoch_verified' => 6, 'session_version_verified' => 2,
            'verified_at' => now(), 'created_at' => now(),
        ]);
        try {
            $this->clearance()->clear($admin, $id);
            $this->fail('Expected unique evidence constraint to reject clearance.');
        } catch (\Illuminate\Database\QueryException $expected) {
            $this->assertSame('committed_pending_proof', DB::table('kfos_original_hr_revocation_events')
                ->where('id', $id)->value('state'));
            $this->assertDatabaseHas('kfos_account_security_epochs', [
                'user_id' => $ordinary->id, 'epoch' => 6, 'revocation_pending' => true,
            ]);
            $this->assertDatabaseMissing('security_audit_logs', [
                'target_user_id' => $ordinary->id,
                'event_type' => 'kfos_original_hr_barrier_cleared',
            ]);
        }
    }

    public function test_readiness_reports_unverified_production_restrictions(): void
    {
        config(['kfos_step10.barrier_clearance_enabled' => false]);
        $this->artisan('kfos:security:step10-readiness', ['--json' => true])
            ->expectsOutputToContain('"production_release_approved": false')
            ->assertSuccessful();
    }
}
