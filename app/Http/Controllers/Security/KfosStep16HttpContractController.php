<?php

namespace App\Http\Controllers\Security;

use App\Http\Controllers\Controller;
use App\Services\Security\KfosAdminRecoveryService;
use App\Services\Security\KfosProtectedStatusChangeGate;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Validation\Rule;

/**
 * STEP 16: test-process-only HTTP contract; NEVER mounted by routes/web.php.
 * JSON request/response integration for synthetic company email + SO/Production
 * preflight. No SMTP, business status writer, production endpoint or UI change.
 */
final class KfosStep16HttpContractController extends Controller
{
    private function testOnly(): void
    {
        abort_unless(
            app()->environment('testing')
                && config('kfos_step16.synthetic_http_contract_enabled', false) === true
                && config('database.default') === 'pgsql'
                && DB::connection()->getDatabaseName() === 'kfos_test',
            404,
            'Step 16 HTTP contract unavailable.'
        );
    }

    public function proposeEmail(Request $request, KfosAdminRecoveryService $recovery): JsonResponse
    {
        $this->testOnly();
        $input = $request->validate([
            'company_email' => ['required', 'string', 'email', 'max:254'],
            'current_password' => ['required', 'string'],
        ]);
        $user = $request->user('web');
        abort_unless($user !== null, 401);
        $changed = $recovery->proposeEmail($user, $input['company_email'], $input['current_password']);
        return response()->json(['proposal_accepted' => $changed, 'verified' => false]);
    }

    public function resendVerification(Request $request, KfosAdminRecoveryService $recovery): JsonResponse
    {
        $this->testOnly();
        $user = $request->user('web');
        abort_unless($user !== null, 401);
        $recovery->resendVerification($user);
        // Never imply a mail was sent just because the HTTP request was received.
        return response()->json(['message' => 'If eligible, verification instructions will be sent.']);
    }

    public function verifyEmail(Request $request, KfosAdminRecoveryService $recovery): JsonResponse
    {
        $this->testOnly();
        $input = $request->validate(['token' => ['required', 'string', 'max:512']]);
        if (! $recovery->verifyEmail($input['token'])) {
            return response()->json(['message' => 'Verification link is invalid or expired.'], 422);
        }
        return response()->json(['verified' => true]);
    }

    public function forgotPassword(Request $request, KfosAdminRecoveryService $recovery): JsonResponse
    {
        $this->testOnly();
        $input = $request->validate(['employee_id' => ['required', 'string', 'max:100']]);
        // AUTH-086/101/102: constant public message, including unknown or locked account.
        return response()->json(['message' => $recovery->requestPasswordReset($input['employee_id'])]);
    }

    public function resetPassword(Request $request, KfosAdminRecoveryService $recovery): JsonResponse
    {
        $this->testOnly();
        $input = $request->validate([
            'token' => ['required', 'string', 'max:512'],
            'password' => ['required', 'string'],
        ]);
        $outcome = $recovery->completePasswordReset($input['token'], $input['password']);
        if (($outcome['success'] ?? false) !== true) {
            return response()->json(['message' => 'Reset link is invalid or expired.'], 422);
        }
        // AUTH-107 permits explicit lock status ONLY after genuine successful redemption.
        if (($outcome['still_locked'] ?? false) === true) {
            return response()->json([
                'password_updated' => true,
                'message' => 'Password updated, but the K-FOS administrator account is still locked. Contact another currently authorized System Administrator through the company internal restoration process.',
            ]);
        }
        return response()->json([
            'password_updated' => true,
            'message' => 'Password updated. Sign in using your Employee ID and new password.',
        ]);
    }

    public function protectedPreflight(Request $request, KfosProtectedStatusChangeGate $gate): JsonResponse
    {
        $this->testOnly();
        $input = $request->validate([
            'module' => ['required', Rule::in(['so', 'production'])],
            'action' => ['required', 'string', 'regex:/^[a-z][a-z0-9._-]{1,79}$/D'],
            'permission_code' => ['required', 'string', 'max:120'],
            'record_id' => ['required', 'integer', 'min:1'],
            'expected_status' => ['required', 'string', 'max:100'],
            'expected_version' => ['required', 'integer', 'min:1'],
        ]);
        $actor = $request->user('web');
        abort_unless($actor !== null, 401);
        DB::transaction(static function () use ($gate, $actor, $input): void {
            $gate->assertAtCommit(
                $actor, $input['module'], $input['action'], $input['permission_code'],
                (int) $input['record_id'], $input['expected_status'], (int) $input['expected_version']
            );
            // Intentionally NO business record update or SO/Production audit.
        });
        return response()->json([
            'synthetic_preflight_passed' => true,
            'business_action_committed' => false,
            'real_business_writer_connected' => false,
        ]);
    }
}
