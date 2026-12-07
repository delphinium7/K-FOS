<?php

namespace App\Services\Security;

use App\Contracts\Security\KfosAdminRecoveryDelivery;
use App\Contracts\Security\KfosCompanyRecoveryEmailPolicy;
use App\Models\User;
use App\Services\Auth\KfosRememberedDeviceService;
use Carbon\CarbonImmutable;
use Illuminate\Auth\Access\AuthorizationException;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use Illuminate\Validation\ValidationException;

/**
 * STEPS 12–13 local foundation ONLY; off by default, no live routes or
 * mailer bound. Contract-bound delivery means no fake email issuance.
 *
 * Approved policy: AUTH-086–107. All persisted tokens are SHA-256 digests;
 * plaintext secrets exist only transiently inside the intended delivery URL.
 * All credential/contact/token/audit mutations share one PostgreSQL lock.
 * Physical file-session deletion and authorized original password-change
 * route integration remain separately unverified release gates.
 */
final class KfosAdminRecoveryService
{
    public const GENERIC_RESPONSE = 'If eligible, recovery instructions will be sent.';

    public function __construct(
        private KfosAuthorization $authorization,
        private KfosRememberedDeviceService $remembered
    ) {}

    private function enabled(): void
    {
        if (config('kfos_steps12_15.recovery_core_enabled', false) !== true) {
            throw new AuthorizationException('Administrator recovery is not activated.');
        }
    }

    private function lock(): void
    {
        DB::select('SELECT pg_advisory_xact_lock(?, ?)', [20261111, 5]);
    }

    private function deliveryReady(string $kind): bool
    {
        $url = config('kfos_steps12_15.'.$kind.'_url');
        return app()->bound(KfosAdminRecoveryDelivery::class)
            && app()->bound(KfosCompanyRecoveryEmailPolicy::class)
            && is_string($url) && str_starts_with($url, 'https://')
            && filter_var($url, FILTER_VALIDATE_URL) !== false;
    }

    private function validEmail(string $email): string
    {
        $email = mb_strtolower(trim($email));
        if (strlen($email) > 254 || ! filter_var($email, FILTER_VALIDATE_EMAIL)
            || ! app()->bound(KfosCompanyRecoveryEmailPolicy::class)
            || ! app(KfosCompanyRecoveryEmailPolicy::class)->eligible($email)) {
            throw ValidationException::withMessages(['company_email' => 'Approved company email required.']);
        }
        return $email;
    }

    private function actor(User $actor): object
    {
        $fresh = DB::table('users')->where('id', $actor->getKey())->lockForUpdate()->first();
        $version = session()->get('kfos_session_version');
        if ($fresh === null || Auth::guard('web')->id() === null
            || (int) Auth::guard('web')->id() !== (int) $actor->id
            || $version === null || (int) $version !== (int) $fresh->session_version
            || ! (bool) $fresh->is_active || (bool) $fresh->is_development_only
            || ! $this->authorization->isSystemAdministrator($actor)) {
            throw new AuthorizationException('Current original administrator session required.');
        }
        $restricted = DB::table('kfos_login_security_states')->where('user_id', $fresh->id)->first();
        if ($restricted === null || $restricted->restricted_at !== null) {
            throw new AuthorizationException('Current account authentication unavailable.');
        }
        if (config('kfos_step8.epoch_admission_enabled', false)) {
            $epoch = DB::table('kfos_account_security_epochs')->where('user_id', $fresh->id)
                ->lockForUpdate()->first();
            if ($epoch === null || $epoch->revocation_pending
                || (int) session()->get('kfos_security_epoch', -1) !== (int) $epoch->epoch) {
                throw new AuthorizationException('Current original security epoch unavailable.');
            }
        }
        return $fresh;
    }

    private function audit(string $event, int $id, array $details): void
    {
        DB::table('security_audit_logs')->insert([
            'actor_user_id' => $id, 'target_user_id' => $id,
            'event_type' => $event, 'result' => 'success',
            'details' => json_encode($details, JSON_THROW_ON_ERROR),
            'is_shared_dev_identity' => false, 'created_at' => now(),
        ]);
    }

    private function activeTokens(int $id, string $purpose): \Illuminate\Database\Query\Builder
    {
        return DB::table('kfos_admin_recovery_challenges')
            ->where('user_id', $id)->where('purpose', $purpose)
            ->whereNull('invalidated_at')->whereNull('consumed_at');
    }

    private function revoke(int $id, string $purpose): void
    {
        $this->activeTokens($id, $purpose)->update(['invalidated_at' => now()]);
    }

    /** @return array{token:string,expires_at:\Carbon\CarbonImmutable} */
    private function newChallenge(int $id, string $purpose, string $email, int $minutes): array
    {
        $token = rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '=');
        $issued = CarbonImmutable::now('UTC');
        $expiry = $issued->addMinutes($minutes);
        DB::table('kfos_admin_recovery_challenges')->insert([
            'user_id' => $id, 'purpose' => $purpose, 'destination_email' => $email,
            'token_digest' => hash('sha256', $token),
            'issued_at' => $issued, 'expires_at' => $expiry, 'created_at' => $issued,
        ]);
        return ['token' => $token, 'expires_at' => $expiry];
    }

    private function deliver(string $kind, string $email, string $token): void
    {
        $url = config('kfos_steps12_15.'.$kind.'_url');
        $url .= (str_contains($url, '?') ? '&' : '?').'token='.rawurlencode($token);
        $sender = app(KfosAdminRecoveryDelivery::class);
        if ($kind === 'verification') {
            $sender->deliverVerification($email, $url);
        } else {
            $sender->deliverPasswordReset($email, $url);
        }
    }

    /** Initial enrollment and replacement both require current password.
     * Old verified recovery remains active until latest proposal verifies.
     */
    public function proposeEmail(User $actor, string $email, string $currentPassword): bool
    {
        $this->enabled();
        if (! $this->deliveryReady('verification')) {
            throw new AuthorizationException('Company email delivery not verified.');
        }
        return DB::transaction(function () use ($actor, $email, $currentPassword): bool {
            $this->lock();
            $user = $this->actor($actor);
            if (! Hash::check($currentPassword, (string) $user->password)) {
                throw new AuthorizationException('Current password verification failed.');
            }
            $email = $this->validEmail($email);
            $contact = DB::table('kfos_admin_recovery_contacts')->where('user_id', $user->id)
                ->lockForUpdate()->first();
            if ($contact !== null && $contact->verified_at !== null
                && $contact->verified_company_email === $email) {
                return false; // Do not issue a fresh link to already verified current email.
            }
            if ($contact !== null && $contact->pending_company_email === $email) {
                // A same-address request is a resend, not a new proposal; it must
                // follow AUTH-100's rolling cooldown rather than circumvent it.
                return $this->sendPending($user->id, $email, true);
            }
            $old = $contact?->verified_company_email;
            if ($contact === null) {
                DB::table('kfos_admin_recovery_contacts')->insert([
                    'user_id' => $user->id, 'pending_company_email' => $email,
                    'pending_requested_at' => now(), 'created_at' => now(), 'updated_at' => now(),
                ]);
            } else {
                DB::table('kfos_admin_recovery_contacts')->where('user_id', $user->id)->update([
                    'pending_company_email' => $email, 'pending_requested_at' => now(),
                    'updated_at' => now(),
                ]);
            }
            // New proposal invalidates previously proposed ownership proofs only
            // after the NEW delivery adapter accepts this new issuance.
            $issue = $this->newChallenge((int) $user->id, 'verify_email', $email, 1440);
            $this->deliver('verification', $email, $issue['token']);
            $this->activeTokens((int) $user->id, 'verify_email')
                ->where('token_digest', '<>', hash('sha256', $issue['token']))
                ->update(['invalidated_at' => now()]);
            $this->audit('kfos_admin_recovery_email_proposed', (int) $user->id, [
                'before_verified_email' => $old, 'proposed_email' => $email,
                'verified_email_unchanged' => true, 'verification_link_minutes' => 1440,
            ]);
            return true;
        }, 3);
    }

    /** Caller must have an original authenticated administrator session. */
    public function resendVerification(User $actor): bool
    {
        $this->enabled();
        if (! $this->deliveryReady('verification')) {
            throw new AuthorizationException('Company email delivery not verified.');
        }
        return DB::transaction(function () use ($actor): bool {
            $this->lock();
            $user = $this->actor($actor);
            $contact = DB::table('kfos_admin_recovery_contacts')->where('user_id', $user->id)
                ->lockForUpdate()->first();
            if ($contact === null || ! is_string($contact->pending_company_email)
                || $contact->pending_company_email === '') {
                return false;
            }
            $email = $this->validEmail($contact->pending_company_email);
            return $this->sendPending((int) $user->id, $email, true);
        }, 3);
    }

    private function sendPending(int $id, string $email, bool $cooldown): bool
    {
        $last = DB::table('kfos_admin_recovery_challenges')
            ->where('user_id', $id)->where('purpose', 'verify_email')
            ->where('destination_email', $email)->orderByDesc('issued_at')->first();
        if ($cooldown && $last !== null
            && CarbonImmutable::parse($last->issued_at, 'UTC')->addSeconds(60)
                ->greaterThan(CarbonImmutable::now('UTC'))) {
            return false; // AUTH-100: no issuance, no replacement or invalidation.
        }
        $issue = $this->newChallenge($id, 'verify_email', $email, 1440);
        $this->deliver('verification', $email, $issue['token']);
        $this->revokeOlderThan($id, 'verify_email', hash('sha256', $issue['token']));
        $this->audit('kfos_admin_recovery_verification_resent', $id, [
            'pending_email' => $email, 'verification_link_minutes' => 1440,
        ]);
        return true;
    }

    private function revokeOlderThan(int $id, string $purpose, string $currentDigest): void
    {
        $this->activeTokens($id, $purpose)->where('token_digest', '<>', $currentDigest)
            ->update(['invalidated_at' => now()]);
    }

    private function findChallenge(string $token, string $purpose): ?object
    {
        if (preg_match('/^[A-Za-z0-9_-]{43}$/D', $token) !== 1) {
            return null;
        }
        return DB::table('kfos_admin_recovery_challenges')
            ->where('token_digest', hash('sha256', $token))->where('purpose', $purpose)->first();
    }

    private function currentChallenge(object $challenge): bool
    {
        return $challenge->consumed_at === null && $challenge->invalidated_at === null
            && CarbonImmutable::parse($challenge->expires_at, 'UTC')
                ->greaterThan(CarbonImmutable::now('UTC'));
    }

    /** Mailbox ownership proof, not a login or a change of account identity. */
    public function verifyEmail(string $token): bool
    {
        $this->enabled();
        return DB::transaction(function () use ($token): bool {
            $this->lock();
            $candidate = $this->findChallenge($token, 'verify_email');
            if ($candidate === null) { return false; }
            $user = User::query()->whereKey($candidate->user_id)->lockForUpdate()->first();
            if ($user === null || ! $user->is_active || $user->is_development_only
                || ! $this->authorization->isSystemAdministrator($user)) { return false; }
            $contact = DB::table('kfos_admin_recovery_contacts')
                ->where('user_id', $user->id)->lockForUpdate()->first();
            $challenge = DB::table('kfos_admin_recovery_challenges')
                ->where('id', $candidate->id)->lockForUpdate()->first();
            if ($contact === null || $challenge === null || ! $this->currentChallenge($challenge)
                || $contact->pending_company_email !== $challenge->destination_email
                || ! app()->bound(KfosCompanyRecoveryEmailPolicy::class)
                || ! app(KfosCompanyRecoveryEmailPolicy::class)->eligible($challenge->destination_email)) {
                return false;
            }
            $old = $contact->verified_at !== null ? $contact->verified_company_email : null;
            DB::table('kfos_admin_recovery_contacts')->where('user_id', $user->id)->update([
                'verified_company_email' => $challenge->destination_email,
                'verified_at' => now(), 'pending_company_email' => null,
                'pending_requested_at' => null, 'updated_at' => now(),
            ]);
            DB::table('kfos_admin_recovery_challenges')->where('id', $challenge->id)
                ->whereNull('consumed_at')->whereNull('invalidated_at')
                ->update(['consumed_at' => now()]);
            $this->revoke((int) $user->id, 'verify_email');
            // AUTH-096: old verified destination reset links invalid immediately
            // at the *same* committed active-email switch.
            if ($old !== null && $old !== $challenge->destination_email) {
                $this->activeTokens((int) $user->id, 'reset_password')
                    ->where('destination_email', $old)->update(['invalidated_at' => now()]);
            }
            $this->audit('kfos_admin_recovery_email_verified', (int) $user->id, [
                'old_verified_email' => $old,
                'new_verified_email' => $challenge->destination_email,
                'invalidated_old_email_reset_links' => $old !== null && $old !== $challenge->destination_email,
            ]);
            return true;
        }, 3);
    }

    /** AUTH-086 generic outward response, including unknown/locked/cooldown.
     * No dedicated unknown Employee ID throttling; eligible account cooldown
     * applies ONLY to independently verified existing administrator accounts.
     */
    public function requestPasswordReset(string $employeeLoginId): string
    {
        $this->enabled();
        if (! $this->deliveryReady('password_reset') || strlen($employeeLoginId) > 200
            || trim($employeeLoginId) === '') { return self::GENERIC_RESPONSE; }
        DB::transaction(function () use ($employeeLoginId): void {
            $this->lock();
            $user = User::query()->where('login_id', trim($employeeLoginId))->lockForUpdate()->first();
            if ($user === null || ! $user->is_active || $user->is_development_only
                || ! $this->authorization->isSystemAdministrator($user)) { return; }
            // AUTH-106: do NOT filter on original fifth-failure lock state.
            $contact = DB::table('kfos_admin_recovery_contacts')
                ->where('user_id', $user->id)->lockForUpdate()->first();
            if ($contact === null || $contact->verified_at === null
                || ! is_string($contact->verified_company_email)
                || ! app(KfosCompanyRecoveryEmailPolicy::class)
                    ->eligible($contact->verified_company_email)) { return; }
            $last = DB::table('kfos_admin_recovery_challenges')
                ->where('user_id', $user->id)->where('purpose', 'reset_password')
                ->orderByDesc('issued_at')->first();
            if ($last !== null && CarbonImmutable::parse($last->issued_at, 'UTC')
                ->addSeconds(60)->greaterThan(CarbonImmutable::now('UTC'))) { return; }
            $challenge = $this->newChallenge((int) $user->id, 'reset_password',
                $contact->verified_company_email, 60);
            $this->deliver('password_reset', $contact->verified_company_email, $challenge['token']);
            $this->revokeOlderThan((int) $user->id, 'reset_password',
                hash('sha256', $challenge['token']));
            $this->audit('kfos_admin_password_reset_link_issued', (int) $user->id, [
                'recovery_email' => $contact->verified_company_email,
                'reset_link_minutes' => 60,
            ]);
        }, 3);
        return self::GENERIC_RESPONSE;
    }

    /** @return array{success:bool,still_locked?:bool} */
    public function completePasswordReset(string $token, string $newPassword): array
    {
        $this->enabled();
        $result = ['success' => false];
        return DB::transaction(function () use ($token, $newPassword, $result): array {
            $this->lock();
            $candidate = $this->findChallenge($token, 'reset_password');
            if ($candidate === null) { return $result; }
            $user = User::query()->whereKey($candidate->user_id)->lockForUpdate()->first();
            if ($user === null || ! $user->is_active || $user->is_development_only
                || ! $this->authorization->isSystemAdministrator($user)) { return $result; }
            $contact = DB::table('kfos_admin_recovery_contacts')->where('user_id', $user->id)
                ->lockForUpdate()->first();
            $challenge = DB::table('kfos_admin_recovery_challenges')
                ->where('id', $candidate->id)->lockForUpdate()->first();
            if ($contact === null || $contact->verified_at === null || $challenge === null
                || ! $this->currentChallenge($challenge)
                || $contact->verified_company_email !== $challenge->destination_email
                || ! app()->bound(KfosCompanyRecoveryEmailPolicy::class)
                || ! app(KfosCompanyRecoveryEmailPolicy::class)->eligible($challenge->destination_email)) {
                return $result;
            }
            // AUTH-009: >=8, at least one upper/lower/digit/symbol.
            if (strlen($newPassword) < 8 || ! preg_match('/[A-Z]/', $newPassword)
                || ! preg_match('/[a-z]/', $newPassword) || ! preg_match('/[0-9]/', $newPassword)
                || ! preg_match('/[^A-Za-z0-9]/', $newPassword)) {
                throw ValidationException::withMessages(['password' => 'Password does not meet confirmed requirements.']);
            }
            $state = DB::table('kfos_login_security_states')->where('user_id', $user->id)
                ->lockForUpdate()->first();
            if ($state === null) { return $result; }
            $locked = $state->restricted_at !== null;
            // Password, original generation invalidation, remember grants and
            // all token consumption are one DB transaction. No unlock.
            DB::table('users')->where('id', $user->id)->update([
                'password' => Hash::make($newPassword),
                'session_version' => DB::raw('session_version + 1'),
                'updated_at' => now(),
            ]);
            $this->remembered->revokeAllForUser((int) $user->id);
            DB::table('kfos_admin_recovery_challenges')->where('id', $challenge->id)
                ->whereNull('consumed_at')->whereNull('invalidated_at')
                ->update(['consumed_at' => now()]);
            $this->revoke((int) $user->id, 'reset_password');
            $this->revoke((int) $user->id, 'verify_email'); // AUTH-105
            DB::table('kfos_admin_recovery_contacts')->where('user_id', $user->id)->update([
                'pending_company_email' => null, 'pending_requested_at' => null, 'updated_at' => now(),
            ]);
            $this->audit('kfos_admin_password_reset_succeeded', (int) $user->id, [
                'locked_remains_locked' => $locked, 'all_old_session_generations_invalidated' => true,
                'all_remembered_grants_revoked' => true, 'pending_email_verification_invalidated' => true,
            ]);
            return ['success' => true, 'still_locked' => $locked];
        }, 3);
    }

    /** Integration hook ONLY. Must run inside the ACTUAL authorized successful
     * AUTH-023/024 voluntary password-change transaction, never on a failure.
     * The current authorized password-change writer is NOT integrated here.
     */
    public function invalidatePendingAfterCommittedVoluntaryChange(int $userId): void
    {
        $this->enabled();
        if (DB::transactionLevel() < 1) {
            throw new AuthorizationException('Actual authenticated credential change transaction required.');
        }
        $this->revoke($userId, 'reset_password'); // AUTH-103
        $this->revoke($userId, 'verify_email'); // AUTH-104
        DB::table('kfos_admin_recovery_contacts')->where('user_id', $userId)->update([
            'pending_company_email' => null, 'pending_requested_at' => null, 'updated_at' => now(),
        ]);
    }
}
