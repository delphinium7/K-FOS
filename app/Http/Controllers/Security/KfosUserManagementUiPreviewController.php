<?php

namespace App\Http\Controllers\Security;

use App\Http\Controllers\Controller;
use App\Services\Security\KfosAuthorization;
use Illuminate\Contracts\View\View;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\DB;

/** Local-only UI preview. Genuine user eligibility is checked through the central registry. */
final class KfosUserManagementUiPreviewController extends Controller
{
    /** Separate SEC-UI-02 preview: only a genuine current universal administrator. */
    public function create(Request $request, KfosAuthorization $authorization): View
    {
        $actor = Auth::guard('web')->user();
        abort_unless($actor !== null, 401);
        abort_unless($authorization->isSystemAdministrator($actor), 403);

        $roles = DB::table('kfos_roles')->where('kind', 'operational')
            ->where('is_active', true)->orderBy('name')->get(['id', 'name']);

        return view('auth.kfos-stage-user-create', [
            'isAdministrator' => true,
            'roles' => $roles,
        ]);
    }

    public function index(Request $request, KfosAuthorization $authorization): View
    {
        $actor = Auth::guard('web')->user();
        abort_unless($actor !== null, 401);

        // Do not grant privilege based on is_system_admin legacy/dev flag.
        $isAdministrator = $authorization->isSystemAdministrator($actor);
        $canChangeStatus = $isAdministrator
            || $authorization->allows($actor, 'security.accounts.status');
        abort_unless($canChangeStatus, 403);

        // Only a real universal administrator may see Add User inputs and role choices.
        $roles = $isAdministrator
            ? DB::table('kfos_roles')->where('kind', 'operational')
                ->where('is_active', true)->orderBy('name')->get(['id', 'name'])
            : collect();

        // Search/filter are GET-only, and always run after the authorization decision.
        // A request may reduce, but never expand, a delegate's permitted target list.
        $searchValue = $request->query('q', '');
        $statusValue = $request->query('status', 'all');
        $search = is_string($searchValue) ? trim($searchValue) : '';
        $status = is_string($statusValue) ? $statusValue : 'all';
        abort_if(mb_strlen($search) > 100 || ! in_array($status, ['all', 'active', 'inactive'], true), 422);

        // Delegates never see universal administrators in the target list.
        // Read-only list remains capped; no data modification occurs on GET.
        // UM-03E: independent read-only status data.
        // Restriction visibility remains administrator-only
        // pending delegated visibility reconciliation.
        $users = DB::table('users as u')
            ->join('employees as e', 'e.id', '=', 'u.employee_id')
            ->leftJoin('kfos_operational_role_assignments as a', 'a.user_id', '=', 'u.id')
            ->leftJoin('kfos_roles as r', 'r.id', '=', 'a.role_id')
            ->leftJoin('kfos_system_administrators as sa', 'sa.user_id', '=', 'u.id')
            ->when($isAdministrator, fn ($query) => $query
                ->leftJoin('kfos_login_security_states as ls', 'ls.user_id', '=', 'u.id'))
            ->where('u.is_development_only', false)
            ->when(! $isAdministrator, fn ($query) => $query->whereNull('sa.user_id'))
            ->when($search !== '', fn ($query) => $query->where(function ($inner) use ($search) {
                $pattern = '%'.str_replace(['\\', '%', '_'], ['\\\\', '\\%', '\\_'], $search).'%';
                $inner->where('e.employee_id', 'ilike', $pattern)
                    ->orWhere('e.name', 'ilike', $pattern)
                    ->orWhere('e.position', 'ilike', $pattern);
            }))
            ->when($status !== 'all', fn ($query) => $query->where('u.is_active', $status === 'active'))
            ->orderBy('e.name')->orderBy('u.id')->limit(50)
            ->select([
                'u.id', 'u.login_id', 'u.name', 'u.is_active',
                'e.employee_id as official_employee_id',
                'e.name as employee_name',
                'e.is_active as employment_is_active',
                'e.position', 'r.name as role_name', 'sa.user_id as universal_admin_id',
            ])
            ->when($isAdministrator, fn ($query) => $query->addSelect([
                'ls.user_id as login_security_state_user_id',
                'ls.restricted_at as login_restricted_at',
            ]))
            ->get();

        return view('auth.kfos-stage-users', [
            'actorId' => (int) $actor->getKey(),
            'isAdministrator' => $isAdministrator,
            'roles' => $roles,
            'users' => $users,
            'search' => $search,
            'statusFilter' => $status,
        ]);
    }

    /**
     * UM-05: Read-only account detail preview.
     * Preserve existing target visibility boundaries.
     */
    public function show(
        Request $request,
        int $user,
        KfosAuthorization $authorization
    ): View {
        $actor = Auth::guard('web')->user();
        abort_unless($actor !== null, 401);

        $isAdministrator =
            $authorization->isSystemAdministrator($actor);

        $canView = $isAdministrator
            || $authorization->allows(
                $actor,
                'security.accounts.status'
            );

        abort_unless($canView, 403);

        $account = $this->findVisibleAccount($user, $isAdministrator);

        abort_if($account === null, 404);

        $canEditRole =
            $account->universal_admin_id === null
            && (
                $isAdministrator
                || $authorization->allows(
                    $actor,
                    'security.roles.assign'
                )
            );

        return view('auth.kfos-stage-user-detail', [
            'actorId' => (int) $actor->getKey(),
            'isAdministrator' => $isAdministrator,
            'account' => $account,
            'canEditRole' => $canEditRole,
        ]);
    }

    /**
     * UM-05: Shared read-only account retrieval.
     * Callers must establish actor authorization first.
     */
    private function findVisibleAccount(
        int $user,
        bool $isAdministrator
    ): ?object {
        return DB::table('users as u')
            ->join(
                'employees as e',
                'e.id',
                '=',
                'u.employee_id'
            )
            ->leftJoin(
                'kfos_operational_role_assignments as a',
                'a.user_id',
                '=',
                'u.id'
            )
            ->leftJoin(
                'kfos_roles as r',
                'r.id',
                '=',
                'a.role_id'
            )
            ->leftJoin(
                'kfos_system_administrators as sa',
                'sa.user_id',
                '=',
                'u.id'
            )
            ->when(
                $isAdministrator,
                fn ($query) => $query->leftJoin(
                    'kfos_login_security_states as ls',
                    'ls.user_id',
                    '=',
                    'u.id'
                )
            )
            ->where('u.id', $user)
            ->where('u.is_development_only', false)
            ->when(
                ! $isAdministrator,
                fn ($query) =>
                    $query->whereNull('sa.user_id')
            )
            ->select([
                'u.id',
                'u.is_active',
                'e.employee_id as official_employee_id',
                'e.name as employee_name',
                'e.position',
                'e.is_active as employment_is_active',
                'a.role_id as operational_role_id',
                'r.name as role_name',
                'sa.user_id as universal_admin_id',
            ])
            ->when(
                $isAdministrator,
                fn ($query) => $query->addSelect([
                    'ls.user_id as login_security_state_user_id',
                    'ls.restricted_at as login_restricted_at',
                ])
            )
            ->first();
    }

    /**
     * UM-05: Authorized operational role edit preview.
     * This method does not perform any account mutation.
     */
    public function edit(
        Request $request,
        int $user,
        KfosAuthorization $authorization
    ): View {
        $actor = Auth::guard('web')->user();
        abort_unless($actor !== null, 401);

        $isAdministrator =
            $authorization->isSystemAdministrator($actor);

        // Preserve the current User Management visibility boundary.
        $canView = $isAdministrator
            || $authorization->allows(
                $actor,
                'security.accounts.status'
            );

        abort_unless($canView, 403);

        $canAssignRole = $isAdministrator
            || $authorization->allows(
                $actor,
                'security.roles.assign'
            );

        abort_unless($canAssignRole, 403);

        $account = $this->findVisibleAccount(
            $user,
            $isAdministrator
        );

        abort_if($account === null, 404);

        // Universal membership is separate from operational roles.
        abort_unless(
            $account->universal_admin_id === null,
            403
        );

        $canReceiveRole =
            (bool) $account->is_active
            && (bool) $account->employment_is_active;

        $roles = $canReceiveRole
            ? DB::table('kfos_roles as r')
                ->where('r.kind', 'operational')
                ->where('r.is_active', true)
                ->when(
                    ! $isAdministrator,
                    fn ($query) => $query->whereNotExists(
                        function ($protected) {
                            $protected->selectRaw('1')
                                ->from('kfos_role_permissions as rp')
                                ->join(
                                    'kfos_permissions as p',
                                    'p.id',
                                    '=',
                                    'rp.permission_id'
                                )
                                ->whereColumn('rp.role_id', 'r.id')
                                ->where('p.is_protected', true);
                        }
                    )
                )
                ->orderBy('r.name')
                ->orderBy('r.id')
                ->get(['r.id', 'r.name'])
            : collect();

        return view('auth.kfos-stage-user-edit', [
            'actorId' => (int) $actor->getKey(),
            'isAdministrator' => $isAdministrator,
            'account' => $account,
            'roles' => $roles,
            'canReceiveRole' => $canReceiveRole,
            'submissionEnabled' => false,
        ]);
    }
}
