<?php

use App\Http\Controllers\Security\KfosUserManagementUiPreviewController;
use Illuminate\Support\Facades\Route;

/* Included ONLY inside Step 5AH's local/debug/opt-in guarded route group. */
Route::middleware(['web', 'auth:web', 'kfos.account', \App\Http\Middleware\KfosFreshSessionGate::class])
    ->get('kfos/security/ui/users', [KfosUserManagementUiPreviewController::class, 'index'])
    ->name('kfos.security.users.ui.index');

Route::middleware(['web', 'auth:web', 'kfos.account', \App\Http\Middleware\KfosFreshSessionGate::class])
    ->get('kfos/security/ui/users/create', [KfosUserManagementUiPreviewController::class, 'create'])
    ->name('kfos.security.users.ui.create');

/* UM-05: Read-only employee login account details. */
Route::middleware(['web', 'auth:web', 'kfos.account', \App\Http\Middleware\KfosFreshSessionGate::class])
    ->get('kfos/security/ui/users/{user}', [KfosUserManagementUiPreviewController::class, 'show'])
    ->whereNumber('user')
    ->name('kfos.security.users.ui.show');

/* UM-05: Authorized operational role edit preview. */
Route::middleware(['web', 'auth:web', 'kfos.account', \App\Http\Middleware\KfosFreshSessionGate::class])
    ->get('kfos/security/ui/users/{user}/edit', [KfosUserManagementUiPreviewController::class, 'edit'])
    ->whereNumber('user')
    ->name('kfos.security.users.ui.edit');
