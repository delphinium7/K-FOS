<?php

namespace Tests\Feature;

use App\Contracts\Security\KfosOriginalContinuationEvidence;
use App\Contracts\Security\KfosTrustedHrInactiveSource;
use App\Models\User;
use App\Services\Security\KfosOriginalAccountEpochGate;
use App\Services\Security\KfosOriginalHrRevocationCoordinator;
use App\Services\Security\KfosStep11ContinuationEvidenceJournal;
use App\Services\Security\KfosStep11HrSourceBridge;
use Illuminate\Auth\Access\AuthorizationException;
use Illuminate\Foundation\Testing\DatabaseTransactions;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Str;
use Tests\TestCase;

/** Synthetic isolated tests only. The inline providers are NOT production proof sources. */
final class KfosStep11HrSourceCleanupTest extends TestCase
{
    use DatabaseTransactions;

    protected function setUp(): void
    {
        parent::setUp();
        $this->assertSame('kfos_test', DB::connection()->getDatabaseName());
        $this->assertGreaterThan(0, DB::connection()->transactionLevel());
        $this->assertTrue(Schema::hasTable('kfos_hr_continuation_cleanup_issues'));
        $this->assertTrue(Schema::hasTable('kfos_hr_continuation_cleanup_attempts'));
        app()->detectEnvironment(fn () => 'local');
        config([
            'app.debug' => true,
            'session.driver' => 'array',
            'kfos_step8.epoch_admission_enabled' => true,
            'kfos_step9.hr_revocation_coordinator_enabled' => true,
            'kfos_step11.source_bridge_enabled' => true,
            'kfos_step11.physical_deletion_evidence_journal_enabled' => true,
        ]);
    }

    private function account(bool $admin = false): User
    {
        $code = 'S11_'.strtoupper(Str::random(15));
        $master = DB::table('employees')->insertGetId([
            'employee_id' => $code, 'name' => 'Step11 Synthetic '.$code,
            'position' => 'Synthetic', 'is_active' => true,
            'created_at' => now(), 'updated_at' => now(),
        ]);
        $id = DB::table('users')->insertGetId([
            'employee_id' => $master, 'login_id' => $code, 'name' => $code,
            'email' => null, 'password' => Hash::make('S11-Test-Only-2026!'),
            'is_active' => true, 'is_development_only' => false,
            'is_system_admin' => false, 'session_version' => 1,
            'created_at' => now(), 'updated_at' => now(),
        ]);
        if ($admin) {
            DB::table('kfos_system_administrators')->insert([
                'user_id' => $id, 'created_at' => now(), 'updated_at' => now(),
            ]);
        }
        DB::table('kfos_account_security_epochs')->insert([
            'user_id' => $id, 'epoch' => 5, 'revocation_pending' => false,
            'created_at' => now(), 'updated_at' => now(),
        ]);
        return User::findOrFail($id);
    }

    private function as(User $actor): void
    {
        $this->actingAs($actor, 'web')->withSession([
            'kfos_session_version' => (int) $actor->session_version,
        ]);
    }

    private function ref(): string { return 'HR-S11-'.strtoupper(Str::random(18)); }

    private function bindHr(array $overrides = []): void
    {
        app()->instance(KfosTrustedHrInactiveSource::class,
            new class($overrides) implements KfosTrustedHrInactiveSource {
                public function __construct(private array $overrides) {}
                public function verifyPrecommit(int $actorUserId, int $originalMasterId, string $eventReference): ?array
                {
                    return array_merge([
                        'verified' => true, 'actor_user_id' => $actorUserId,
                        'employee_master_id' => $originalMasterId,
                        'event_reference' => $eventReference,
                        'transition' => 'Active->Inactive',
                    ], $this->overrides);
                }
            });
    }

    private function bindPhysical(array $overrides = []): void
    {
        app()->instance(KfosOriginalContinuationEvidence::class,
            new class($overrides) implements KfosOriginalContinuationEvidence {
                public function __construct(private array $overrides) {}
                public function initialFailure(array $original, string $kind, string $safeIssueReference): ?array
                {
                    return array_merge($original, [
                        'verified_source' => true,
                        'continuation_kind' => $kind,
                        'safe_issue_reference' => $safeIssueReference,
                        'source_proof_reference' => 'S11-PROOF-'.strtoupper(Str::random(20)),
                        'initial_physical_deletion_failed' => true,
                        'failure_occurred_at' => now()->toIso8601String(),
                    ], $this->overrides);
                }
                public function completedRetry(array $original, string $kind, string $safeIssueReference, string $attemptReference): ?array
                {
                    return array_merge($original, [
                        'verified_source' => true,
                        'continuation_kind' => $kind,
                        'safe_issue_reference' => $safeIssueReference,
                        'source_proof_reference' => 'S11-RETRY-'.strtoupper(Str::random(20)),
                        'attempt_reference' => $attemptReference,
                        'actually_completed' => true,
                        'outcome' => 'failed',
                        'verified_physically_absent' => false,
                        'completed_at' => now()->toIso8601String(),
                    ], $this->overrides);
                }
            });
    }

    /** @return array{0:User,1:User,2:int} */
    private function committed(): array
    {
        $admin = $this->account(true); $target = $this->account();
        $this->as($admin);
        $eventRef = $this->ref();
        $event = app(KfosOriginalHrRevocationCoordinator::class)
            ->prepare($admin, (int) $target->employee_id, $eventRef);
        $this->assertTrue(app(KfosOriginalHrRevocationCoordinator::class)->commitInactive($admin, $event));
        return [$admin, $target, $event];
    }

    private function journal(): KfosStep11ContinuationEvidenceJournal
    {
        return app(KfosStep11ContinuationEvidenceJournal::class);
    }

    public function test_bridge_disabled_by_default_cannot_change_employment(): void
    {
        $admin = $this->account(true); $target = $this->account();
        $this->as($admin); $this->bindHr();
        config(['kfos_step11.source_bridge_enabled' => false]);
        $this->expectException(AuthorizationException::class);
        try { app(KfosStep11HrSourceBridge::class)->inactivate($admin, $target->employee_id, $this->ref()); }
        finally { $this->assertDatabaseHas('employees', ['id' => $target->employee_id, 'is_active' => true]); }
    }

    public function test_bridge_denies_missing_trusted_hr_source(): void
    {
        $admin = $this->account(true); $target = $this->account(); $this->as($admin);
        $this->expectException(AuthorizationException::class);
        app(KfosStep11HrSourceBridge::class)->inactivate($admin, $target->employee_id, $this->ref());
    }

    public function test_verified_source_uses_existing_original_HR_commit_and_keeps_barrier_pending(): void
    {
        $admin = $this->account(true); $target = $this->account(); $this->as($admin); $this->bindHr();
        $ref = $this->ref();
        $first = app(KfosStep11HrSourceBridge::class)->inactivate($admin, $target->employee_id, $ref);
        $this->assertTrue($first['new_hr_commit']);
        $second = app(KfosStep11HrSourceBridge::class)->inactivate($admin, $target->employee_id, $ref);
        $this->assertSame($first['event_id'], $second['event_id']);
        $this->assertFalse($second['new_hr_commit']);
        $this->assertDatabaseHas('employees', ['id' => $target->employee_id, 'is_active' => false]);
        $this->assertDatabaseHas('kfos_account_security_epochs', [
            'user_id' => $target->id, 'epoch' => 6, 'revocation_pending' => true,
        ]);
        $this->assertDatabaseHas('kfos_original_hr_revocation_events', [
            'id' => $first['event_id'], 'state' => 'committed_pending_proof',
        ]);
        $this->assertFalse(app(KfosOriginalAccountEpochGate::class)->eligible($target, 5, 1));
    }

    public function test_source_identity_mismatch_never_prepares_event_or_writes_HR(): void
    {
        $admin = $this->account(true); $target = $this->account(); $this->as($admin);
        $this->bindHr(['employee_master_id' => (int) $target->employee_id + 5]);
        $this->expectException(AuthorizationException::class);
        try { app(KfosStep11HrSourceBridge::class)->inactivate($admin, $target->employee_id, $this->ref()); }
        finally { $this->assertDatabaseHas('employees', ['id' => $target->employee_id, 'is_active' => true]); }
    }

    public function test_untrusted_non_admin_cannot_commit_even_with_fake_source(): void
    {
        $outsider = $this->account(); $target = $this->account(); $this->as($outsider); $this->bindHr();
        $this->expectException(AuthorizationException::class);
        app(KfosStep11HrSourceBridge::class)->inactivate($outsider, $target->employee_id, $this->ref());
    }

    public function test_missing_physical_evidence_provider_fails_closed(): void
    {
        [$admin, $target, $event] = $this->committed();
        $this->expectException(AuthorizationException::class);
        $this->journal()->registerInitialFailure($admin, $event, 'session', 'SAFE-S11-ISSUE-A');
    }

    public function test_verified_initial_failure_is_one_issue_and_not_a_failed_retry(): void
    {
        [$admin, $target, $event] = $this->committed(); $this->bindPhysical();
        $id = $this->journal()->registerInitialFailure($admin, $event, 'session', 'SAFE-S11-ISSUE-A');
        $again = $this->journal()->registerInitialFailure($admin, $event, 'session', 'SAFE-S11-ISSUE-A');
        $this->assertSame($id, $again);
        $this->assertDatabaseHas('kfos_hr_continuation_cleanup_issues', [
            'id' => $id, 'account_user_id' => $target->id,
            'state' => 'unresolved', 'completed_failed_retries' => 0,
        ]);
        $this->assertSame(1, DB::table('security_audit_logs')
            ->where('target_user_id', $target->id)
            ->where('event_type', 'kfos_original_continuation_physical_delete_failed')->count());
    }

    public function test_missing_true_initial_failure_is_not_logged_as_a_failure(): void
    {
        [$admin, $target, $event] = $this->committed();
        $this->bindPhysical(['initial_physical_deletion_failed' => false]);
        $this->expectException(AuthorizationException::class);
        try { $this->journal()->registerInitialFailure($admin, $event, 'session', 'SAFE-S11-ISSUE-A'); }
        finally { $this->assertSame(0, DB::table('kfos_hr_continuation_cleanup_issues')->count()); }
    }

    public function test_two_original_continuations_remain_separately_traceable(): void
    {
        [$admin, $target, $event] = $this->committed(); $this->bindPhysical();
        $a = $this->journal()->registerInitialFailure($admin, $event, 'session', 'SAFE-S11-ISSUE-A');
        $b = $this->journal()->registerInitialFailure($admin, $event, 'remember', 'SAFE-S11-ISSUE-B');
        $this->assertNotSame($a, $b);
        $this->assertSame(2, DB::table('kfos_hr_continuation_cleanup_issues')->count());
    }

    public function test_one_completed_failed_retry_counts_once_on_duplicate_delivery(): void
    {
        [$admin, $target, $event] = $this->committed(); $this->bindPhysical();
        $id = $this->journal()->registerInitialFailure($admin, $event, 'session', 'SAFE-S11-ISSUE-A');
        $this->assertSame('failed', $this->journal()->recordCompletedRetry($admin, $id, 'S11-ATTEMPT-ONE'));
        $this->assertSame('failed', $this->journal()->recordCompletedRetry($admin, $id, 'S11-ATTEMPT-ONE'));
        $this->assertDatabaseHas('kfos_hr_continuation_cleanup_issues', [
            'id' => $id, 'completed_failed_retries' => 1, 'state' => 'unresolved',
        ]);
        $this->assertSame(1, DB::table('kfos_hr_continuation_cleanup_attempts')->count());
    }

    public function test_three_distinct_completed_failed_retries_reach_review_threshold(): void
    {
        [$admin, $target, $event] = $this->committed(); $this->bindPhysical();
        $id = $this->journal()->registerInitialFailure($admin, $event, 'session', 'SAFE-S11-ISSUE-A');
        foreach (['S11-ATTEMPT-ONE', 'S11-ATTEMPT-TWO', 'S11-ATTEMPT-THREE'] as $key) {
            $this->assertSame('failed', $this->journal()->recordCompletedRetry($admin, $id, $key));
        }
        $this->assertDatabaseHas('kfos_hr_continuation_cleanup_issues', [
            'id' => $id, 'state' => 'unresolved', 'completed_failed_retries' => 3,
        ]);
        $this->assertSame(3, DB::table('kfos_hr_continuation_cleanup_attempts')->count());
        // Classification is recorded for existing authorized future diagnostics;
        // NO new notification, page, schedule or production access is created.
    }

    public function test_verified_physical_resolution_closes_only_the_matching_issue(): void
    {
        [$admin, $target, $event] = $this->committed();
        $this->bindPhysical(['outcome' => 'resolved', 'verified_physically_absent' => true]);
        $id = $this->journal()->registerInitialFailure($admin, $event, 'remember', 'SAFE-S11-ISSUE-A');
        $this->assertSame('resolved', $this->journal()->recordCompletedRetry($admin, $id, 'S11-ATTEMPT-ONE'));
        $this->assertDatabaseHas('kfos_hr_continuation_cleanup_issues', ['id' => $id, 'state' => 'resolved']);
        $this->assertDatabaseHas('kfos_account_security_epochs', [
            'user_id' => $target->id, 'revocation_pending' => true,
        ]); // journal never clears event barrier.
        $this->expectException(AuthorizationException::class);
        $this->journal()->recordCompletedRetry($admin, $id, 'S11-ATTEMPT-TWO');
    }

    public function test_unverified_success_does_not_close_original_issue(): void
    {
        [$admin, $target, $event] = $this->committed(); $this->bindPhysical();
        $id = $this->journal()->registerInitialFailure($admin, $event, 'session', 'SAFE-S11-ISSUE-A');
        $this->bindPhysical(['outcome' => 'resolved', 'verified_physically_absent' => false]);
        $this->expectException(AuthorizationException::class);
        try { $this->journal()->recordCompletedRetry($admin, $id, 'S11-ATTEMPT-ONE'); }
        finally { $this->assertDatabaseHas('kfos_hr_continuation_cleanup_issues', ['id' => $id, 'state' => 'unresolved']); }
    }

    public function test_original_account_hr_correction_never_revives_old_epoch(): void
    {
        [$admin, $target, $event] = $this->committed();
        DB::table('employees')->where('id', $target->employee_id)->update(['is_active' => true]);
        $this->assertFalse(app(KfosOriginalAccountEpochGate::class)->eligible($target, 5, 1));
        $this->assertFalse(app(KfosOriginalAccountEpochGate::class)->eligible($target, 6, 2));
    }

    public function test_readiness_always_reports_production_not_ready(): void
    {
        config(['kfos_step11.source_bridge_enabled' => false]);
        $this->artisan('kfos:security:step11-readiness', ['--json' => true])
            ->expectsOutputToContain('"production_release_approved": false')->assertSuccessful();
    }
}
