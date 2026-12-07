<?php

namespace App\Services\Security;

use App\Contracts\Security\KfosOriginalContinuationEvidence;
use App\Models\User;
use Illuminate\Auth\Access\AuthorizationException;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\DB;

/**
 * Step 11 safe, SOURCE-VERIFIED journal of completed physical deletion work.
 * Does NOT delete sessions, schedule retries, clear barriers or approve HR edits.
 * It never accepts browser claims as evidence; no production provider is bound.
 * One issue per genuinely distinct original continuation, one event per actual
 * completed retry. The original failed attempt never counts as a retry.
 */
final class KfosStep11ContinuationEvidenceJournal
{
    public function __construct(private KfosAuthorization $authorization) {}

    private function requireEnabled(): void
    {
        if (config('kfos_step11.physical_deletion_evidence_journal_enabled', false) !== true
            || config('kfos_step8.epoch_admission_enabled', false) !== true
            || ! app()->bound(KfosOriginalContinuationEvidence::class)) {
            throw new AuthorizationException('Independent physical deletion evidence is unavailable.');
        }
    }

    private function validateSafeReference(string $reference): void
    {
        if (preg_match('/^[A-Za-z0-9][A-Za-z0-9._:-]{7,99}$/D', $reference) !== 1) {
            throw new AuthorizationException('A non-secret original evidence identity is required.');
        }
    }

    private function checkActor(User $actor): void
    {
        $current = DB::table('users')->where('id', $actor->getKey())->lockForUpdate()->first();
        $issuedVersion = session()->get('kfos_session_version');
        if (Auth::guard('web')->id() === null
            || (int) Auth::guard('web')->id() !== (int) $actor->getKey()
            || $current === null || $issuedVersion === null
            || (int) $issuedVersion !== (int) $current->session_version
            || ! $this->authorization->isSystemAdministrator($actor)) {
            throw new AuthorizationException('Verified current universal administrator required.');
        }
    }

    /** @return array{original_event_id:int,account_user_id:int,employee_master_id:int,event_reference:string,epoch_before:int,epoch_after:int,original_committed_at:string} */
    private function original(int $eventId): array
    {
        $event = DB::table('kfos_original_hr_revocation_events')->where('id', $eventId)
            ->lockForUpdate()->first();
        if ($event === null || ! in_array($event->state, ['committed_pending_proof', 'cleared'], true)
            || $event->epoch_after === null || $event->session_version_after === null) {
            throw new AuthorizationException('Genuine committed original HR revocation required.');
        }
        $employee = DB::table('employees')->where('id', $event->employee_master_id)->lockForUpdate()->first();
        $user = DB::table('users')->where('id', $event->account_user_id)->lockForUpdate()->first();
        if ($employee === null || $user === null
            || (int) $user->employee_id !== (int) $employee->id
            || $this->authorization->isSystemAdministrator(User::findOrFail($user->id))) {
            throw new AuthorizationException('Original ordinary account identity changed.');
        }
        if (! DB::table('security_audit_logs')->where('target_user_id', $user->id)
            ->where('event_type', 'kfos_original_hr_employment_inactivated')
            ->where('result', 'success')
            ->whereRaw("details->>'original_event_reference' = ?", [$event->event_reference])->exists()) {
            throw new AuthorizationException('Original immutable HR event audit unavailable.');
        }
        return [
            'original_event_id' => (int) $event->id,
            'account_user_id' => (int) $user->id,
            'employee_master_id' => (int) $employee->id,
            'event_reference' => (string) $event->event_reference,
            'epoch_before' => (int) $event->epoch_before,
            'epoch_after' => (int) $event->epoch_after,
            'original_committed_at' => (string) $event->committed_at,
        ];
    }

    private function proofMatches(array $proof, array $expected, string $kind, string $reference): bool
    {
        if (($proof['verified_source'] ?? null) !== true
            || ($proof['continuation_kind'] ?? null) !== $kind
            || ($proof['safe_issue_reference'] ?? null) !== $reference) {
            return false;
        }
        foreach ($expected as $name => $value) {
            if (($proof[$name] ?? null) !== $value) {
                return false;
            }
        }
        $proofRef = $proof['source_proof_reference'] ?? null;
        return is_string($proofRef)
            && preg_match('/^[A-Za-z0-9][A-Za-z0-9._:-]{7,119}$/D', $proofRef) === 1;
    }

    private function audit(User $actor, array $original, string $event, array $details): void
    {
        DB::table('security_audit_logs')->insert([
            'actor_user_id' => (int) $actor->getKey(),
            'target_user_id' => $original['account_user_id'],
            'event_type' => $event,
            'result' => 'success',
            'details' => json_encode($details, JSON_THROW_ON_ERROR),
            'is_shared_dev_identity' => false,
            'created_at' => now(),
        ]);
    }

    /** A separately source-verified ORIGINAL failed physical deletion; never infer from zero rows. */
    public function registerInitialFailure(User $actor, int $eventId, string $kind, string $safeIssueReference): int
    {
        $this->requireEnabled();
        $this->validateSafeReference($safeIssueReference);
        if (! in_array($kind, ['session', 'remember'], true)) {
            throw new AuthorizationException('Physical continuation type unverified.');
        }
        return DB::transaction(function () use ($actor, $eventId, $kind, $safeIssueReference): int {
            DB::select('SELECT pg_advisory_xact_lock(?, ?)', [20261111, 5]);
            $this->checkActor($actor);
            $original = $this->original($eventId);
            $existing = DB::table('kfos_hr_continuation_cleanup_issues')
                ->where('original_event_id', $eventId)->where('continuation_kind', $kind)
                ->where('safe_issue_reference', $safeIssueReference)->lockForUpdate()->first();
            if ($existing !== null) {
                return (int) $existing->id; // No duplicate original failure or audit.
            }
            $proof = app(KfosOriginalContinuationEvidence::class)
                ->initialFailure($original, $kind, $safeIssueReference);
            if (! is_array($proof) || ! $this->proofMatches($proof, $original, $kind, $safeIssueReference)
                || ($proof['initial_physical_deletion_failed'] ?? null) !== true
                || ! is_string($proof['failure_occurred_at'] ?? null)) {
                throw new AuthorizationException('Initial physical deletion failure was not verified.');
            }
            $occurredAt = \Carbon\CarbonImmutable::parse($proof['failure_occurred_at']);
            if ($occurredAt->isFuture() || $occurredAt->lessThan(\Carbon\CarbonImmutable::parse($original['original_committed_at'])->startOfSecond())) {
                throw new AuthorizationException('Original failed deletion timestamp invalid.');
            }
            $id = DB::table('kfos_hr_continuation_cleanup_issues')->insertGetId([
                'original_event_id' => $eventId,
                'account_user_id' => $original['account_user_id'],
                'employee_master_id' => $original['employee_master_id'],
                'continuation_kind' => $kind,
                'safe_issue_reference' => $safeIssueReference,
                'source_proof_reference' => $proof['source_proof_reference'],
                'state' => 'unresolved',
                'completed_failed_retries' => 0,
                'initial_failure_at' => $occurredAt,
                'created_at' => now(), 'updated_at' => now(),
            ]);
            $this->audit($actor, $original, 'kfos_original_continuation_physical_delete_failed', [
                'original_event_id' => $eventId, 'issue_id' => $id,
                'continuation_kind' => $kind,
                'source_proof_reference' => $proof['source_proof_reference'],
                'initial_failure_at' => $occurredAt->toIso8601String(),
                'physical_deletion' => 'failed',
            ]);
            return (int) $id;
        }, 3);
    }

    /**
     * Record ONE actually completed and independently verified retry.
     * A repeated same attempt ID never counts twice. No automatic retry occurs.
     * @return string failed|resolved
     */
    public function recordCompletedRetry(User $actor, int $issueId, string $attemptReference): string
    {
        $this->requireEnabled();
        $this->validateSafeReference($attemptReference);
        return DB::transaction(function () use ($actor, $issueId, $attemptReference): string {
            DB::select('SELECT pg_advisory_xact_lock(?, ?)', [20261111, 5]);
            $this->checkActor($actor);
            $issue = DB::table('kfos_hr_continuation_cleanup_issues')
                ->where('id', $issueId)->lockForUpdate()->first();
            if ($issue === null) {
                throw new AuthorizationException('Original deletion issue unavailable.');
            }
            $original = $this->original((int) $issue->original_event_id);
            if ((int) $issue->account_user_id !== $original['account_user_id']
                || (int) $issue->employee_master_id !== $original['employee_master_id']) {
                throw new AuthorizationException('Original deletion issue identity changed.');
            }
            $prior = DB::table('kfos_hr_continuation_cleanup_attempts')
                ->where('attempt_reference', $attemptReference)->lockForUpdate()->first();
            if ($prior !== null) {
                if ((int) $prior->issue_id !== $issueId) {
                    throw new AuthorizationException('Retry attempt identity already used by another issue.');
                }
                return (string) $prior->outcome;
            }
            if ($issue->state !== 'unresolved') {
                throw new AuthorizationException('Resolved continuation cannot receive a new retry.');
            }
            $proof = app(KfosOriginalContinuationEvidence::class)->completedRetry(
                $original, (string) $issue->continuation_kind,
                (string) $issue->safe_issue_reference, $attemptReference
            );
            if (! is_array($proof) || ! $this->proofMatches($proof, $original,
                    (string) $issue->continuation_kind, (string) $issue->safe_issue_reference)
                || ($proof['attempt_reference'] ?? null) !== $attemptReference
                || ($proof['actually_completed'] ?? null) !== true
                || ! in_array($proof['outcome'] ?? null, ['failed', 'resolved'], true)
                || ! is_string($proof['completed_at'] ?? null)
                || (($proof['outcome'] === 'resolved')
                    && ($proof['verified_physically_absent'] ?? null) !== true)) {
                throw new AuthorizationException('Actual completed deletion retry not independently verified.');
            }
            $completedAt = \Carbon\CarbonImmutable::parse($proof['completed_at']);
            if ($completedAt->isFuture() || $completedAt->lessThan(\Carbon\CarbonImmutable::parse($issue->initial_failure_at))) {
                throw new AuthorizationException('Actual retry completion time invalid.');
            }
            $outcome = (string) $proof['outcome'];
            DB::table('kfos_hr_continuation_cleanup_attempts')->insert([
                'issue_id' => $issueId, 'attempt_reference' => $attemptReference,
                'outcome' => $outcome,
                'source_proof_reference' => $proof['source_proof_reference'],
                'verified_by_user_id' => $actor->getKey(),
                'observed_at' => $completedAt, 'created_at' => now(),
            ]);
            $count = (int) $issue->completed_failed_retries + ($outcome === 'failed' ? 1 : 0);
            DB::table('kfos_hr_continuation_cleanup_issues')->where('id', $issueId)->update([
                'state' => $outcome === 'resolved' ? 'resolved' : 'unresolved',
                'completed_failed_retries' => $count,
                'resolved_at' => $outcome === 'resolved' ? $completedAt : null,
                'updated_at' => now(),
            ]);
            $this->audit($actor, $original, 'kfos_original_continuation_physical_delete_retry', [
                'original_event_id' => (int) $issue->original_event_id,
                'issue_id' => $issueId,
                'attempt_reference' => $attemptReference,
                'actual_completed_outcome' => $outcome,
                'source_proof_reference' => $proof['source_proof_reference'],
                'completed_failed_retries' => $count,
                'persistent_review_threshold_reached' => $count >= 3 && $outcome === 'failed',
                'completed_at' => $completedAt->toIso8601String(),
            ]);
            return $outcome;
        }, 3);
    }
}
