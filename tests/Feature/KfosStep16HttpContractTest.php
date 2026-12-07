<?php

namespace Tests\Feature;

use App\Contracts\Security\KfosAdminRecoveryDelivery;
use App\Contracts\Security\KfosCompanyRecoveryEmailPolicy;
use App\Contracts\Security\KfosMandatoryAuditPathEvidence;
use App\Contracts\Security\KfosProtectedRecordSource;
use App\Models\User;
use Illuminate\Foundation\Testing\DatabaseTransactions;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Str;
use Tests\TestCase;

/**
 * Isolated HTTP CONTRACT tests, not actual SMTP, UI rendering, browser E2E or
 * real SO/Production commits. Only synthetic kfos_test identities and fakes.
 */
final class KfosStep16HttpContractTest extends TestCase
{
    use DatabaseTransactions;

    private const ORIGINAL_PASSWORD = 'Synthetic-Step16-Current1!';
    private const NEW_PASSWORD = 'Synthetic-Step16-Changed2!';
    private const BASE = '/__kfos_step16_test_contract';

    private KfosStep16MemoryDelivery $delivery;

    protected function setUp(): void
    {
        parent::setUp();
        $this->assertSame('kfos_test', DB::connection()->getDatabaseName());
        $this->assertGreaterThan(0, DB::connection()->transactionLevel());
        foreach (['kfos_admin_recovery_contacts', 'kfos_admin_recovery_challenges',
            'kfos_login_security_states', 'kfos_audit_path_recovery_receipts'] as $table) {
            $this->assertTrue(Schema::hasTable($table), 'Missing isolated fixture table '.$table);
        }
        config([
            'session.driver' => 'array',
            'kfos_step16.synthetic_http_contract_enabled' => true,
            'kfos_steps12_15.recovery_core_enabled' => true,
            'kfos_steps12_15.audit_path_gate_enabled' => true,
            'kfos_steps12_15.protected_change_gate_enabled' => true,
            'kfos_steps12_15.verification_url' => 'https://example.test/kfos/verify',
            'kfos_steps12_15.password_reset_url' => 'https://example.test/kfos/reset',
            'kfos_step8.epoch_admission_enabled' => false,
        ]);
        app()->instance(KfosCompanyRecoveryEmailPolicy::class,
            new class implements KfosCompanyRecoveryEmailPolicy {
                public function eligible(string $email): bool
                { return str_ends_with($email, '@example.company'); }
            }
        );
        $this->delivery = new KfosStep16MemoryDelivery();
        app()->instance(KfosAdminRecoveryDelivery::class, $this->delivery);
        // Never mounted in routes/web.php. Explicit private test route registration.
        require base_path('routes/kfos-step16-test-contract.php');
    }

    private function employee(bool $administrator = true): User
    {
        $code = 'S16_'.strtoupper(Str::random(17));
        $master = DB::table('employees')->insertGetId([
            'employee_id' => $code, 'name' => 'Synthetic Step16 '.$code,
            'position' => 'Synthetic Test Role', 'is_active' => true,
            'created_at' => now(), 'updated_at' => now(),
        ]);
        $user = DB::table('users')->insertGetId([
            'employee_id' => $master, 'login_id' => $code, 'name' => 'Synthetic '.$code,
            'email' => null, 'password' => Hash::make(self::ORIGINAL_PASSWORD),
            'is_active' => true, 'is_development_only' => false,
            'is_system_admin' => false, 'session_version' => 1,
            'created_at' => now(), 'updated_at' => now(),
        ]);
        if ($administrator) {
            DB::table('kfos_system_administrators')->insert([
                'user_id' => $user, 'created_at' => now(), 'updated_at' => now(),
            ]);
        }
        DB::table('kfos_login_security_states')->insert([
            'user_id' => $user, 'failed_attempts' => 0,
            'created_at' => now(), 'updated_at' => now(),
        ]);
        return User::findOrFail($user);
    }

    private function signIn(User $user): void
    {
        $this->actingAs($user, 'web')
            ->withSession(['kfos_session_version' => (int) $user->session_version]);
    }

    private function activeEmail(User $user, string $email = 'old@example.company'): void
    {
        DB::table('kfos_admin_recovery_contacts')->insert([
            'user_id' => $user->id, 'verified_company_email' => $email,
            'verified_at' => now(), 'created_at' => now(), 'updated_at' => now(),
        ]);
    }

    private function parseToken(string $url): string
    {
        parse_str((string) parse_url($url, PHP_URL_QUERY), $query);
        $this->assertArrayHasKey('token', $query);
        return (string) $query['token'];
    }

    private function propose(string $email, string $password = self::ORIGINAL_PASSWORD)
    {
        return $this->postJson(self::BASE.'/recovery/email/propose', [
            'company_email' => $email, 'current_password' => $password,
        ]);
    }

    private function forgot(string $id)
    {
        return $this->postJson(self::BASE.'/recovery/password/forgot', ['employee_id' => $id]);
    }

    private function reset(string $token, string $password = self::NEW_PASSWORD)
    {
        return $this->postJson(self::BASE.'/recovery/password/reset', [
            'token' => $token, 'password' => $password,
        ]);
    }

    public function test_test_only_controller_is_disabled_without_explicit_test_opt_in(): void
    {
        config(['kfos_step16.synthetic_http_contract_enabled' => false]);
        $this->forgot('UNKNOWN-S16')->assertNotFound();
        $this->assertCount(0, $this->delivery->resetLinks);
    }

    public function test_unauthenticated_administrator_email_enrollment_is_not_available(): void
    {
        $this->propose('first@example.company')->assertUnauthorized();
        $this->assertCount(0, $this->delivery->verifyLinks);
    }

    public function test_ordinary_employee_cannot_propose_a_system_admin_email(): void
    {
        $employee = $this->employee(false);
        $this->signIn($employee);
        $this->propose('first@example.company')->assertForbidden();
        $this->assertDatabaseMissing('kfos_admin_recovery_contacts', ['user_id' => $employee->id]);
    }

    public function test_wrong_current_password_never_accepts_an_email_or_emits_verification_link(): void
    {
        $admin = $this->employee(); $this->signIn($admin);
        $this->propose('first@example.company', 'incorrect')->assertForbidden();
        $this->assertDatabaseMissing('kfos_admin_recovery_contacts', ['user_id' => $admin->id]);
        $this->assertCount(0, $this->delivery->verifyLinks);
    }

    public function test_first_admin_email_enrollment_verification_and_replay_are_http_tested(): void
    {
        $admin = $this->employee(); $this->signIn($admin);
        $this->propose('first@example.company')->assertOk()
            ->assertJson(['proposal_accepted' => true, 'verified' => false]);
        $this->assertDatabaseHas('kfos_admin_recovery_contacts', [
            'user_id' => $admin->id, 'pending_company_email' => 'first@example.company',
            'verified_company_email' => null,
        ]);
        $this->assertCount(1, $this->delivery->verifyLinks);
        $token = $this->parseToken($this->delivery->verifyLinks[0]);
        $this->postJson(self::BASE.'/recovery/email/verify', ['token' => $token])
            ->assertOk()->assertJson(['verified' => true]);
        $this->postJson(self::BASE.'/recovery/email/verify', ['token' => $token])
            ->assertStatus(422);
        $this->assertDatabaseHas('kfos_admin_recovery_contacts', [
            'user_id' => $admin->id, 'verified_company_email' => 'first@example.company',
            'pending_company_email' => null,
        ]);
    }

    public function test_email_replacement_keeps_previous_verified_destination_until_proof(): void
    {
        $admin = $this->employee(); $this->activeEmail($admin); $this->signIn($admin);
        $this->propose('new@example.company')->assertOk();
        $this->assertDatabaseHas('kfos_admin_recovery_contacts', [
            'user_id' => $admin->id, 'verified_company_email' => 'old@example.company',
            'pending_company_email' => 'new@example.company',
        ]);
        $this->postJson(self::BASE.'/recovery/email/verify', [
            'token' => $this->parseToken($this->delivery->verifyLinks[0]),
        ])->assertOk();
        $this->assertDatabaseHas('kfos_admin_recovery_contacts', [
            'user_id' => $admin->id, 'verified_company_email' => 'new@example.company',
            'pending_company_email' => null,
        ]);
    }

    public function test_resend_cooldown_does_not_invalidate_the_original_verified_link(): void
    {
        $admin = $this->employee(); $this->signIn($admin);
        $this->propose('first@example.company')->assertOk();
        $first = $this->parseToken($this->delivery->verifyLinks[0]);
        $this->postJson(self::BASE.'/recovery/email/resend', [])->assertOk()
            ->assertJsonPath('message', 'If eligible, verification instructions will be sent.');
        $this->assertCount(1, $this->delivery->verifyLinks);
        $this->postJson(self::BASE.'/recovery/email/verify', ['token' => $first])->assertOk();
    }

    public function test_forgot_password_never_enumerates_admin_unknown_or_cooldown(): void
    {
        $admin = $this->employee(); $this->activeEmail($admin);
        $unknown = $this->forgot('unknown-S16-id')->assertOk()->json('message');
        $known = $this->forgot($admin->login_id)->assertOk()->json('message');
        $cooldown = $this->forgot($admin->login_id)->assertOk()->json('message');
        $this->assertSame($unknown, $known);
        $this->assertSame($known, $cooldown);
        $this->assertCount(1, $this->delivery->resetLinks);
    }

    public function test_expired_reset_link_never_changes_password_or_session_generation(): void
    {
        $admin = $this->employee(); $this->activeEmail($admin);
        $this->forgot($admin->login_id)->assertOk();
        $token = $this->parseToken($this->delivery->resetLinks[0]);
        DB::table('kfos_admin_recovery_challenges')->where('token_digest', hash('sha256', $token))
            ->update(['expires_at' => now()->subSecond()]);
        $this->reset($token)->assertStatus(422);
        $this->assertDatabaseHas('users', ['id' => $admin->id, 'session_version' => 1]);
        $this->assertTrue(Hash::check(self::ORIGINAL_PASSWORD,
            DB::table('users')->where('id', $admin->id)->value('password')));
    }

    public function test_successful_email_password_reset_invalidates_old_session_and_replay(): void
    {
        $admin = $this->employee(); $this->activeEmail($admin);
        $this->signIn($admin);
        $this->forgot($admin->login_id)->assertOk();
        $token = $this->parseToken($this->delivery->resetLinks[0]);
        $this->reset($token)->assertOk()->assertJson(['password_updated' => true]);
        $this->reset($token)->assertStatus(422);
        $this->assertDatabaseHas('users', ['id' => $admin->id, 'session_version' => 2]);
        $this->assertTrue(Hash::check(self::NEW_PASSWORD,
            DB::table('users')->where('id', $admin->id)->value('password')));
        // Current authenticated Laravel session still carries old version.
        $this->propose('second@example.company', self::NEW_PASSWORD)->assertForbidden();
    }

    public function test_locked_administrator_reset_shows_lock_only_after_success_and_never_unblocks(): void
    {
        $admin = $this->employee(); $this->activeEmail($admin);
        DB::table('kfos_login_security_states')->where('user_id', $admin->id)
            ->update(['failed_attempts' => 5, 'restricted_at' => now(), 'updated_at' => now()]);
        $this->forgot('UNKNOWN-S16')->assertOk()
            ->assertDontSee('locked');
        $this->forgot($admin->login_id)->assertOk()
            ->assertDontSee('locked');
        $token = $this->parseToken($this->delivery->resetLinks[0]);
        $this->reset($token)->assertOk()
            ->assertSee('still locked')->assertJson(['password_updated' => true]);
        $this->assertNotNull(DB::table('kfos_login_security_states')
            ->where('user_id', $admin->id)->value('restricted_at'));
        $this->reset($token)->assertStatus(422)->assertDontSee('still locked');
    }

    public function test_http_protected_preflight_denies_when_real_audit_source_is_absent(): void
    {
        $admin = $this->employee(); $this->signIn($admin);
        $permission = (string) DB::table('kfos_permissions')->value('code');
        $this->assertNotSame('', $permission);
        $this->postJson(self::BASE.'/protected/preflight', [
            'module' => 'so', 'action' => 'approve', 'permission_code' => $permission,
            'record_id' => 1234, 'expected_status' => 'pending', 'expected_version' => 3,
        ])->assertForbidden();
        $this->assertSame(0, DB::table('kfos_audit_path_recovery_receipts')->count());
    }

    public function test_positive_synthetic_preflight_never_claims_any_business_commit(): void
    {
        $admin = $this->employee(); $this->signIn($admin);
        $permission = (string) DB::table('kfos_permissions')->value('code');
        $this->assertNotSame('', $permission);
        app()->instance(KfosMandatoryAuditPathEvidence::class,
            new class implements KfosMandatoryAuditPathEvidence {
                public function verify(string $module, string $action): ?array
                {
                    return [
                        'module' => $module, 'action' => $action,
                        'dependency_map_verified' => true,
                        'mandatory_durable_audit_write_readback_verified' => true,
                        'known_pending_events_identified_and_recoverable' => true,
                        'no_unverified_shared_dependencies' => true,
                        'dependency_revision' => 'SYNTHETIC-STEP16-REV',
                        'proof_reference' => 'SYNTHETIC-STEP16-PROOF',
                        'service_principal' => 'SYNTHETIC-SERVICE',
                    ];
                }
            }
        );
        app()->instance(KfosProtectedRecordSource::class,
            new class implements KfosProtectedRecordSource {
                public function matchesCurrent(string $module, int $recordId,
                    string $expectedStatus, int $expectedVersion): bool
                {
                    return $module === 'so' && $recordId === 1234
                        && $expectedStatus === 'pending' && $expectedVersion === 3;
                }
            }
        );
        $this->postJson(self::BASE.'/protected/preflight', [
            'module' => 'so', 'action' => 'approve', 'permission_code' => $permission,
            'record_id' => 1234, 'expected_status' => 'pending', 'expected_version' => 3,
        ])->assertOk()->assertJson([
            'synthetic_preflight_passed' => true,
            'business_action_committed' => false,
            'real_business_writer_connected' => false,
        ]);
        $this->assertSame(0, DB::table('kfos_audit_path_recovery_receipts')->count());
    }

    public function test_readiness_report_marks_real_ui_email_and_business_integration_unverified(): void
    {
        config(['kfos_step16.synthetic_http_contract_enabled' => false]);
        // A single Artisan::line() emits the complete JSON report as one
        // output event. Two queued expectsOutputToContain() checks would
        // incorrectly require two separate events, even when both JSON
        // fields are present. Inspect the actual decoded report instead.
        $exitCode = \Illuminate\Support\Facades\Artisan::call(
            'kfos:security:step16-readiness', ['--json' => true]
        );
        $this->assertSame(0, $exitCode);
        $report = json_decode(
            \Illuminate\Support\Facades\Artisan::output(),
            true,
            512,
            JSON_THROW_ON_ERROR
        );
        $this->assertSame(16, $report['step']);
        $this->assertFalse($report['production_release_approved']);
        $this->assertSame(
            'NOT_VALIDATED',
            $report['checks']['real_inbox_delivery_and_verified_link_click'] ?? null
        );
    }
}

/** Never a real email provider. Transient URLs are kept in test process only. */
final class KfosStep16MemoryDelivery implements KfosAdminRecoveryDelivery
{
    /** @var list<string> */
    public array $verifyLinks = [];
    /** @var list<string> */
    public array $resetLinks = [];

    public function deliverVerification(string $companyEmail, string $verificationUrl): void
    { $this->verifyLinks[] = $verificationUrl; }

    public function deliverPasswordReset(string $companyEmail, string $passwordResetUrl): void
    { $this->resetLinks[] = $passwordResetUrl; }
}
