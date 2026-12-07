<?php

namespace Tests\Feature;

use App\Contracts\Security\KfosAdminRecoveryDelivery;
use App\Contracts\Security\KfosCompanyRecoveryEmailPolicy;
use App\Models\User;
use App\Services\Security\KfosAdminRecoveryService;
use Illuminate\Auth\Access\AuthorizationException;
use Illuminate\Foundation\Testing\DatabaseTransactions;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Str;
use Illuminate\Validation\ValidationException;
use Tests\TestCase;

/** Strictly synthetic original accounts; no actual email leaves test process. */
final class KfosSteps12To15RecoveryTest extends TestCase
{
    use DatabaseTransactions;
    private const PASSWORD = 'Synthetic-Step12-Original1!';

    private FakeKfosRecoveryDelivery $delivery;

    protected function setUp(): void
    {
        parent::setUp();
        $this->assertSame('kfos_test', DB::connection()->getDatabaseName());
        $this->assertGreaterThan(0, DB::connection()->transactionLevel());
        $this->assertTrue(Schema::hasTable('kfos_admin_recovery_challenges'));
        $this->assertTrue(Schema::hasTable('kfos_admin_recovery_contacts'));
        config([
            'kfos_steps12_15.recovery_core_enabled' => true,
            'kfos_steps12_15.verification_url' => 'https://example.test/kfos/recovery/verify',
            'kfos_steps12_15.password_reset_url' => 'https://example.test/kfos/recovery/reset',
            'kfos_step8.epoch_admission_enabled' => false,
            'session.driver' => 'array',
        ]);
        app()->instance(KfosCompanyRecoveryEmailPolicy::class, new class implements KfosCompanyRecoveryEmailPolicy {
            public function eligible(string $email): bool { return str_ends_with($email, '@example.company'); }
        });
        $this->delivery = new FakeKfosRecoveryDelivery();
        app()->instance(KfosAdminRecoveryDelivery::class, $this->delivery);
    }

    private function account(bool $admin = true): User
    {
        $code = 'S12_'.strtoupper(Str::random(18));
        $master = DB::table('employees')->insertGetId([
            'employee_id' => $code, 'name' => 'Synthetic Step12 '.$code,
            'position' => 'Synthetic Role', 'is_active' => true,
            'created_at' => now(), 'updated_at' => now(),
        ]);
        $id = DB::table('users')->insertGetId([
            'employee_id' => $master, 'login_id' => $code,
            'name' => 'Synthetic Step12 '.$code, 'email' => null,
            'password' => Hash::make(self::PASSWORD),
            'is_active' => true, 'is_development_only' => false,
            'is_system_admin' => false, 'session_version' => 1,
            'created_at' => now(), 'updated_at' => now(),
        ]);
        if ($admin) {
            DB::table('kfos_system_administrators')->insert([
                'user_id' => $id, 'created_at' => now(), 'updated_at' => now(),
            ]);
        }
        DB::table('kfos_login_security_states')->insert([
            'user_id' => $id, 'failed_attempts' => 0,
            'created_at' => now(), 'updated_at' => now(),
        ]);
        return User::findOrFail($id);
    }

    private function signIn(User $admin): void
    {
        $this->actingAs($admin, 'web')
            ->withSession(['kfos_session_version' => (int) $admin->session_version]);
    }

    private function service(): KfosAdminRecoveryService
    {
        return app(KfosAdminRecoveryService::class);
    }

    private function token(string $url): string
    {
        parse_str((string) parse_url($url, PHP_URL_QUERY), $parameters);
        $this->assertArrayHasKey('token', $parameters);
        return $parameters['token'];
    }

    private function activeContact(User $admin, string $email = 'verified@example.company'): void
    {
        DB::table('kfos_admin_recovery_contacts')->insert([
            'user_id' => $admin->id, 'verified_company_email' => $email,
            'verified_at' => now(), 'created_at' => now(), 'updated_at' => now(),
        ]);
    }

    public function test_default_disabled_denies_even_an_authenticated_administrator(): void
    {
        $admin = $this->account(); $this->signIn($admin);
        config(['kfos_steps12_15.recovery_core_enabled' => false]);
        $this->expectException(AuthorizationException::class);
        $this->service()->proposeEmail($admin, 'one@example.company', self::PASSWORD);
    }

    public function test_current_password_required_and_no_unverified_contact_on_failure(): void
    {
        $admin = $this->account(); $this->signIn($admin);
        $this->expectException(AuthorizationException::class);
        try { $this->service()->proposeEmail($admin, 'one@example.company', 'bad-password'); }
        finally {
            $this->assertDatabaseMissing('kfos_admin_recovery_contacts', ['user_id' => $admin->id]);
            $this->assertCount(0, $this->delivery->verifyLinks);
        }
    }

    public function test_only_company_email_eligible_and_no_delivery_to_personal_address(): void
    {
        $admin = $this->account(); $this->signIn($admin);
        $this->expectException(ValidationException::class);
        try { $this->service()->proposeEmail($admin, 'personal@gmail.com', self::PASSWORD); }
        finally { $this->assertCount(0, $this->delivery->verifyLinks); }
    }

    public function test_initial_enrollment_requires_mailbox_proof_and_token_is_hashed(): void
    {
        $admin = $this->account(); $this->signIn($admin);
        $this->assertTrue($this->service()->proposeEmail($admin, 'one@example.company', self::PASSWORD));
        $this->assertDatabaseHas('kfos_admin_recovery_contacts', [
            'user_id' => $admin->id, 'pending_company_email' => 'one@example.company',
            'verified_company_email' => null,
        ]);
        $token = $this->token($this->delivery->verifyLinks[0]);
        $row = DB::table('kfos_admin_recovery_challenges')->where('user_id', $admin->id)->first();
        $this->assertSame(hash('sha256', $token), $row->token_digest);
        $this->assertNotSame($token, $row->token_digest);
        $this->assertTrue($this->service()->verifyEmail($token));
        $this->assertFalse($this->service()->verifyEmail($token));
        $this->assertDatabaseHas('kfos_admin_recovery_contacts', [
            'user_id' => $admin->id, 'verified_company_email' => 'one@example.company',
            'pending_company_email' => null,
        ]);
    }

    public function test_unverified_replacement_keeps_old_verified_address_active(): void
    {
        $admin = $this->account(); $this->activeContact($admin); $this->signIn($admin);
        $this->assertTrue($this->service()->proposeEmail($admin, 'new@example.company', self::PASSWORD));
        $this->assertDatabaseHas('kfos_admin_recovery_contacts', [
            'user_id' => $admin->id, 'verified_company_email' => 'verified@example.company',
            'pending_company_email' => 'new@example.company',
        ]);
        $this->assertTrue($this->service()->verifyEmail($this->token($this->delivery->verifyLinks[0])));
        $this->assertDatabaseHas('kfos_admin_recovery_contacts', [
            'user_id' => $admin->id, 'verified_company_email' => 'new@example.company',
        ]);
    }

    public function test_verification_resend_rolling_cooldown_preserves_existing_link(): void
    {
        $admin = $this->account(); $this->signIn($admin);
        $this->service()->proposeEmail($admin, 'pending@example.company', self::PASSWORD);
        $token = $this->token($this->delivery->verifyLinks[0]);
        $this->assertFalse($this->service()->resendVerification($admin));
        $this->assertCount(1, $this->delivery->verifyLinks);
        $this->assertTrue($this->service()->verifyEmail($token));
    }

    public function test_new_proposal_invalidates_earlier_proposed_address(): void
    {
        $admin = $this->account(); $this->signIn($admin);
        $this->service()->proposeEmail($admin, 'old@example.company', self::PASSWORD);
        $first = $this->token($this->delivery->verifyLinks[0]);
        $this->service()->proposeEmail($admin, 'new@example.company', self::PASSWORD);
        $second = $this->token($this->delivery->verifyLinks[1]);
        $this->assertFalse($this->service()->verifyEmail($first));
        $this->assertTrue($this->service()->verifyEmail($second));
    }

    public function test_expired_verification_link_does_not_switch_address(): void
    {
        $admin = $this->account(); $this->activeContact($admin); $this->signIn($admin);
        $this->service()->proposeEmail($admin, 'new@example.company', self::PASSWORD);
        $token = $this->token($this->delivery->verifyLinks[0]);
        DB::table('kfos_admin_recovery_challenges')->where('token_digest', hash('sha256', $token))
            ->update(['expires_at' => now()->subSecond()]);
        $this->assertFalse($this->service()->verifyEmail($token));
        $this->assertDatabaseHas('kfos_admin_recovery_contacts', [
            'user_id' => $admin->id, 'verified_company_email' => 'verified@example.company',
        ]);
    }

    public function test_unknown_and_cooldown_forgot_requests_are_identical_and_do_not_rotate_old_token(): void
    {
        $admin = $this->account(); $this->activeContact($admin);
        $generic = $this->service()->requestPasswordReset('unknown-S12-ID');
        $first = $this->service()->requestPasswordReset($admin->login_id);
        $this->assertSame($generic, $first);
        $this->assertCount(1, $this->delivery->resetLinks);
        $token = $this->token($this->delivery->resetLinks[0]);
        $again = $this->service()->requestPasswordReset($admin->login_id);
        $this->assertSame($generic, $again);
        $this->assertCount(1, $this->delivery->resetLinks);
        $this->assertDatabaseHas('kfos_admin_recovery_challenges', [
            'user_id' => $admin->id, 'token_digest' => hash('sha256', $token),
            'invalidated_at' => null,
        ]);
    }

    public function test_email_switch_invalidates_old_mailbox_reset_link(): void
    {
        $admin = $this->account(); $this->activeContact($admin);
        $this->service()->requestPasswordReset($admin->login_id);
        $old = $this->token($this->delivery->resetLinks[0]);
        $this->signIn($admin);
        $this->service()->proposeEmail($admin, 'new@example.company', self::PASSWORD);
        $this->assertTrue($this->service()->verifyEmail($this->token($this->delivery->verifyLinks[0])));
        $this->assertDatabaseHas('kfos_admin_recovery_challenges', [
            'token_digest' => hash('sha256', $old), 'destination_email' => 'verified@example.company',
        ]);
        $this->assertFalse($this->service()->completePasswordReset($old, 'New-Step13-Password1!')['success']);
    }

    public function test_locked_administrator_can_reset_but_does_not_become_unlocked(): void
    {
        $admin = $this->account(); $this->activeContact($admin);
        $lockedAt = now()->subMinute();
        DB::table('kfos_login_security_states')->where('user_id', $admin->id)
            ->update(['failed_attempts' => 5, 'restricted_at' => $lockedAt]);
        DB::table('kfos_remembered_devices')->insert([
            'user_id' => $admin->id, 'token_hash' => hash('sha256', 'S12-static-synthetic-remembered'),
            'session_version_at_issue' => 1, 'issued_at' => now(),
            'expires_at' => now()->addDays(90), 'revoked_at' => null,
            'created_at' => now(), 'updated_at' => now(),
        ]);
        $this->service()->requestPasswordReset($admin->login_id);
        $token = $this->token($this->delivery->resetLinks[0]);
        $out = $this->service()->completePasswordReset($token, 'New-Step13-Password1!');
        $this->assertSame(['success' => true, 'still_locked' => true], $out);
        $this->assertTrue(Hash::check('New-Step13-Password1!', DB::table('users')->where('id', $admin->id)->value('password')));
        $this->assertDatabaseHas('users', ['id' => $admin->id, 'session_version' => 2]);
        $this->assertDatabaseHas('kfos_login_security_states', [
            'user_id' => $admin->id, 'failed_attempts' => 5,
        ]);
        $this->assertNotNull(DB::table('kfos_login_security_states')->where('user_id', $admin->id)->value('restricted_at'));
        $this->assertNotNull(DB::table('kfos_remembered_devices')->where('user_id', $admin->id)->value('revoked_at'));
        $this->assertFalse($this->service()->completePasswordReset($token, 'Another-New-Password1!')['success']);
    }

    public function test_weak_password_rejected_without_premature_session_revocation(): void
    {
        $admin = $this->account(); $this->activeContact($admin);
        $this->service()->requestPasswordReset($admin->login_id);
        $token = $this->token($this->delivery->resetLinks[0]);
        $this->expectException(ValidationException::class);
        try { $this->service()->completePasswordReset($token, 'alllowercase'); }
        finally {
            $this->assertDatabaseHas('users', ['id' => $admin->id, 'session_version' => 1]);
            $this->assertNull(DB::table('kfos_admin_recovery_challenges')
                ->where('token_digest', hash('sha256', $token))->value('consumed_at'));
        }
    }

    public function test_expired_password_reset_token_never_changes_password(): void
    {
        $admin = $this->account(); $this->activeContact($admin);
        $this->service()->requestPasswordReset($admin->login_id);
        $token = $this->token($this->delivery->resetLinks[0]);
        DB::table('kfos_admin_recovery_challenges')->where('token_digest', hash('sha256', $token))
            ->update(['expires_at' => now()->subSecond()]);
        $this->assertFalse($this->service()->completePasswordReset($token, 'New-Step13-Password1!')['success']);
        $this->assertDatabaseHas('users', ['id' => $admin->id, 'session_version' => 1]);
    }

    public function test_successful_reset_invalidates_pending_email_ownership_proof(): void
    {
        $admin = $this->account(); $this->activeContact($admin); $this->signIn($admin);
        $this->service()->proposeEmail($admin, 'new@example.company', self::PASSWORD);
        $verification = $this->token($this->delivery->verifyLinks[0]);
        $this->service()->requestPasswordReset($admin->login_id);
        $reset = $this->token($this->delivery->resetLinks[0]);
        $this->assertTrue($this->service()->completePasswordReset($reset, 'New-Step13-Password1!')['success']);
        $this->assertFalse($this->service()->verifyEmail($verification));
        $this->assertDatabaseHas('kfos_admin_recovery_contacts', [
            'user_id' => $admin->id, 'verified_company_email' => 'verified@example.company',
            'pending_company_email' => null,
        ]);
    }

    public function test_non_administrator_cannot_enroll_company_recovery_email(): void
    {
        $ordinary = $this->account(false); $this->signIn($ordinary);
        $this->expectException(AuthorizationException::class);
        $this->service()->proposeEmail($ordinary, 'ordinary@example.company', self::PASSWORD);
    }
}

/** Test-only delivery adapter: URLs remain in memory and never leave process. */
final class FakeKfosRecoveryDelivery implements KfosAdminRecoveryDelivery
{
    /** @var list<string> */
    public array $verifyLinks = [];
    /** @var list<string> */
    public array $resetLinks = [];
    public function deliverVerification(string $companyEmail, string $verificationUrl): void
    {
        $this->verifyLinks[] = $verificationUrl;
    }
    public function deliverPasswordReset(string $companyEmail, string $passwordResetUrl): void
    {
        $this->resetLinks[] = $passwordResetUrl;
    }
}
