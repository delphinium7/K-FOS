<?php

use App\Http\Controllers\Security\KfosStep16HttpContractController;
use App\Http\Middleware\KfosFreshSessionGate;
use Illuminate\Support\Facades\Route;

/**
 * NEVER include from routes/web.php or any production route bootstrap.
 * Loaded explicitly in tests/Feature/KfosStep16HttpContractTest.php only.
 * Controller refuses requests outside the isolated testing environment.
 */
Route::middleware('web')->prefix('__kfos_step16_test_contract')->group(static function (): void {
    Route::post('recovery/email/verify', [KfosStep16HttpContractController::class, 'verifyEmail']);
    Route::post('recovery/password/forgot', [KfosStep16HttpContractController::class, 'forgotPassword']);
    Route::post('recovery/password/reset', [KfosStep16HttpContractController::class, 'resetPassword']);
    Route::middleware(['auth:web', 'kfos.account', KfosFreshSessionGate::class])->group(static function (): void {
        Route::post('recovery/email/propose', [KfosStep16HttpContractController::class, 'proposeEmail']);
        Route::post('recovery/email/resend', [KfosStep16HttpContractController::class, 'resendVerification']);
        Route::post('protected/preflight', [KfosStep16HttpContractController::class, 'protectedPreflight']);
    });
});
