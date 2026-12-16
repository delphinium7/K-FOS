<?php

namespace Tests\Feature;

use App\Http\Middleware\EnsureKfosAuthStageLocal;
use App\Http\Middleware\KfosRestoreRememberedSession;
use App\Models\User;
use Illuminate\Foundation\Testing\DatabaseTransactions;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Str;
use Tests\TestCase;

final class KfosUserManagementUiPreviewTest extends TestCase
{
    use DatabaseTransactions;

    private const URL = 'http://localhost:8080/kfos/security/ui/users';
    private const CREATE_URL = 'http://localhost:8080/kfos/security/ui/users/create';

    protected function setUp(): void
    {
        parent::setUp();
        $this->assertSame('kfos_test', DB::connection()->getDatabaseName());
        $this->assertGreaterThan(0, DB::connection()->transactionLevel());
        app()->detectEnvironment(fn () => 'local');
        config(['app.debug' => true, 'app.url' => 'http://localhost:8080', 'session.driver' => 'array']);
        Route::middleware([EnsureKfosAuthStageLocal::class, KfosRestoreRememberedSession::class])
            ->group(function (): void {
                require base_path('routes/kfos-security-users.php');
                require base_path('routes/kfos-security-ui.php');
            });
        // Dynamically registered test routes are added after Laravel's normal
        // boot-time name-index refresh. Refresh the route-name lookup so
        // Blade route('...') can resolve the two named POST endpoints.
        // This changes ONLY this isolated test's router, not application routes.
        $this->app['router']->getRoutes()->refreshNameLookups();
        $this->assertTrue(Route::has('kfos.security.users.store'));
        $this->assertTrue(Route::has('kfos.security.users.status.update'));
        $this->assertTrue(Route::has('kfos.security.users.ui.create'));
    }

    private function account(bool $admin = false, bool $dev = false): User
    {
        $code = 'T5AK_'.strtoupper(Str::random(14));
        $employeePk = $dev ? null : DB::table('employees')->insertGetId([
            'employee_id' => $code, 'name' => 'Synthetic User '. $code,
            'position' => 'Synthetic Operator', 'is_active' => true,
            'created_at' => now(), 'updated_at' => now(),
        ]);
        $user = new User();
        $user->forceFill([
            'employee_id' => $employeePk, 'login_id' => $code,
            'name' => 'Synthetic User '. $code, 'email' => null,
            'password' => Hash::make('Synthetic-5AK-Password-2026!'),
            'is_active' => true, 'is_system_admin' => $dev,
            'is_development_only' => $dev, 'session_version' => 1,
        ])->save();
        if ($admin) DB::table('kfos_system_administrators')->insert([
            'user_id' => $user->id, 'created_at' => now(), 'updated_at' => now(),
        ]);
        return $user;
    }

    private function login(User $actor, int $version = 1): void
    {
        $this->actingAs($actor, 'web')->withSession(['kfos_session_version' => $version]);
    }

    private function grantStatusPermission(User $actor): void
    {
        $roleId = DB::table('kfos_roles')->insertGetId([
            'code' => 't5ak_'.strtolower(Str::random(15)),
            'name' => 'T5AK Status Role '.strtoupper(Str::random(12)),
            'kind' => 'operational', 'is_active' => true,
            'created_at' => now(), 'updated_at' => now(),
        ]);
        $permissionId = DB::table('kfos_permissions')
            ->where('code', 'security.accounts.status')->value('id');
        $this->assertNotNull($permissionId);
        DB::table('kfos_role_permissions')->insert([
            'role_id' => $roleId, 'permission_id' => $permissionId,
            'created_at' => now(), 'updated_at' => now(),
        ]);
        DB::table('kfos_operational_role_assignments')->insert([
            'user_id' => $actor->id, 'role_id' => $roleId,
            'created_at' => now(), 'updated_at' => now(),
        ]);
    }

    public function test_genuine_administrator_can_see_disabled_add_user_preview(): void
    {
        $admin = $this->account(true);
        $roleId = DB::table('kfos_roles')->insertGetId([
            'code' => 't5ak_'.strtolower(Str::random(15)),
            'name' => 'T5AK Active Role', 'kind' => 'operational', 'is_active' => true,
            'created_at' => now(), 'updated_at' => now(),
        ]);
        $this->login($admin);
        $this->get(self::URL)->assertOk()
            ->assertSee('Create Employee Login')
            ->assertSee('K-FOS')
            ->assertSee('Employee Login Accounts')
            ->assertDontSee('T5AK Active Role')
            ->assertDontSee('Synthetic-5AK-Password-2026!');
        $this->get(self::CREATE_URL)->assertOk()
            ->assertSee('Create Employee Login')
            ->assertSee('T5AK Active Role')
            ->assertSee('Account creation unavailable')
            ->assertSee('Save User')
            ->assertSee('id="username"', false)
            ->assertDontSee('name="_token"', false)
            ->assertDontSee('Synthetic-5AK-Password-2026!');
        $this->assertGreaterThan(0, $roleId);
    }

    public function test_delegate_sees_ordinary_status_targets_but_never_admin_or_add_user_form(): void
    {
        $delegate = $this->account();
        $admin = $this->account(true);
        $ordinary = $this->account();
        $this->grantStatusPermission($delegate);
        $this->login($delegate);
        $this->get(self::URL)->assertOk()
            ->assertDontSee('Create Employee Login')
            ->assertSee($ordinary->login_id)
            ->assertDontSee($admin->login_id)
            ->assertSee('Own account — no self-deactivation');
    }

    public function test_ordinary_user_without_status_permission_is_denied(): void
    {
        $this->login($this->account());
        $this->get(self::URL)->assertForbidden();
    }

    public function test_dev_identity_or_legacy_admin_flag_never_grants_real_ui_access(): void
    {
        $dev = $this->account(false, true);
        $this->login($dev);
        $this->assertNotSame(200, $this->get(self::URL)->status());
    }

    public function test_unauthenticated_user_cannot_view_employee_account_list(): void
    {
        $this->assertNotSame(200, $this->get(self::URL)->status());
    }

    public function test_stale_session_cannot_view_management_page(): void
    {
        $this->login($this->account(true), 0);
        $this->assertNotSame(200, $this->get(self::URL)->status());
    }

    public function test_administrator_can_filter_by_employee_id_and_account_status(): void
    {
        $admin = $this->account(true);
        $active = $this->account();
        $inactive = $this->account();
        DB::table('users')->where('id', $inactive->id)->update(['is_active' => false]);
        $this->login($admin);
        $this->get(self::URL.'?status=active&q='.urlencode($active->login_id))
            ->assertOk()->assertSee($active->login_id)
            ->assertDontSee($inactive->login_id)
            ->assertSee('Account status');
        $this->get(self::URL.'?status=inactive&q='.urlencode($inactive->login_id))
            ->assertOk()->assertSee($inactive->login_id)
            ->assertDontSee($active->login_id);
    }

    public function test_delegated_filters_never_expose_administrator_accounts(): void
    {
        $delegate = $this->account();
        $admin = $this->account(true);
        $this->grantStatusPermission($delegate);
        $this->login($delegate);
        $this->get(self::URL.'?q='.urlencode($admin->login_id))
            ->assertOk()
            // The requested ID is echoed back in the search field; that is
            // expected and must not be mistaken for a disclosed account row.
            ->assertSee('value="'.e($admin->login_id).'"', false)
            ->assertSee('No eligible accounts found.')
            ->assertDontSee('<td>'.e($admin->login_id).'</td>', false);
    }

    public function test_invalid_account_status_filter_is_rejected(): void
    {
        $this->login($this->account(true));
        $this->get(self::URL.'?status=unknown')->assertStatus(422);
    }

    public function test_delegate_cannot_open_the_separate_add_user_screen(): void
    {
        $delegate = $this->account();
        $this->grantStatusPermission($delegate);
        $this->login($delegate);
        $this->get(self::CREATE_URL)->assertForbidden();
        $this->get(self::URL)->assertOk()->assertDontSee('href="'.self::CREATE_URL.'"', false);
    }

    public function test_guest_and_stale_administrator_cannot_open_add_user_screen(): void
    {
        $this->assertNotSame(200, $this->get(self::CREATE_URL)->status());
        $this->login($this->account(true), 0);
        $this->assertNotSame(200, $this->get(self::CREATE_URL)->status());
    }

    public function test_development_identity_cannot_open_add_user_screen(): void
    {
        $this->login($this->account(false, true));
        $this->assertNotSame(200, $this->get(self::CREATE_URL)->status());
    }

    public function test_nonlocal_environment_cannot_access_the_preview(): void
    {
        $this->login($this->account(true));
        app()->detectEnvironment(fn () => 'production');
        $this->get(self::URL)->assertNotFound();
    }

    // UM-REC-04B.3F: equivalent source-level reconstruction.
    // Employee Master identity is assigned at fixture creation.
    // No existing Employee ID is subsequently modified.
    private function authoritativeIdentityFixture(): array
    {
        $suffix = strtoupper(Str::random(12));
        $officialId = 'UMID_'.$suffix;
        $loginId = 'UMLOGIN_'.$suffix;
        $officialName = 'Master Name '.$suffix;
        $accountName = 'Legacy Account '.$suffix;
        $position = 'Master Position '.$suffix;

        $employeePk = DB::table('employees')->insertGetId([
            'employee_id' => $officialId,
            'name' => $officialName,
            'position' => $position,
            'is_active' => true,
            'created_at' => now(),
            'updated_at' => now(),
        ]);

        $user = new User();
        $user->forceFill([
            'employee_id' => $employeePk,
            'login_id' => $loginId,
            'name' => $accountName,
            'email' => null,
            'password' => Hash::make('Synthetic-5AK-Password-2026!'),
            'is_active' => true,
            'is_system_admin' => false,
            'is_development_only' => false,
            'session_version' => 1,
        ])->save();

        return [
            'user' => $user,
            'official_id' => $officialId,
            'official_name' => $officialName,
            'login_id' => $loginId,
            'account_name' => $accountName,
            'position' => $position,
        ];
    }

    public function test_list_displays_authoritative_employee_identity(): void
    {
        $admin = $this->account(true);
        $target = $this->authoritativeIdentityFixture();

        $this->login($admin);

        $this->get(self::URL.'?q='.urlencode($target['official_id']))
            ->assertOk()
            ->assertSee('<td>'.e($target['official_id']).'</td>', false)
            ->assertSee('<td>'.e($target['official_name']).'</td>', false)
            ->assertDontSee('<td>'.e($target['login_id']).'</td>', false)
            ->assertDontSee('<td>'.e($target['account_name']).'</td>', false);
    }

    public function test_employee_id_search_uses_employee_master(): void
    {
        $admin = $this->account(true);
        $target = $this->authoritativeIdentityFixture();

        $this->login($admin);

        $this->get(self::URL.'?q='.urlencode(strtolower($target['official_id'])))
            ->assertOk()
            ->assertSee('<td>'.e($target['official_id']).'</td>', false);

        $this->get(self::URL.'?q='.urlencode($target['login_id']))
            ->assertOk()
            ->assertSee('No eligible accounts found.')
            ->assertDontSee('<td>'.e($target['official_id']).'</td>', false);
    }

    public function test_employee_name_search_uses_employee_master(): void
    {
        $admin = $this->account(true);
        $target = $this->authoritativeIdentityFixture();

        $this->login($admin);

        $this->get(self::URL.'?q='.urlencode(strtolower($target['official_name'])))
            ->assertOk()
            ->assertSee('<td>'.e($target['official_name']).'</td>', false)
            ->assertSee('<td>'.e($target['official_id']).'</td>', false);

        $this->get(self::URL.'?q='.urlencode($target['account_name']))
            ->assertOk()
            ->assertSee('No eligible accounts found.')
            ->assertDontSee('<td>'.e($target['official_id']).'</td>', false);
    }

    public function test_employee_position_search_remains_available(): void
    {
        $admin = $this->account(true);
        $target = $this->authoritativeIdentityFixture();

        $this->login($admin);

        $this->get(self::URL.'?q='.urlencode(strtolower($target['position'])))
            ->assertOk()
            ->assertSee('<td>'.e($target['official_id']).'</td>', false)
            ->assertSee('<td>'.e($target['position']).'</td>', false);
    }

    public function test_administrator_header_label_is_conditional(): void
    {
        $admin = $this->account(true);
        $delegate = $this->account();
        $this->grantStatusPermission($delegate);

        $this->login($admin);

        $this->get(self::URL)
            ->assertOk()
            ->assertSee('SECURITY / USER MANAGEMENT')
            ->assertSee('SYSTEM ADMINISTRATOR VIEW');

        $this->login($delegate);

        $this->get(self::URL)
            ->assertOk()
            ->assertSee('SECURITY / USER MANAGEMENT')
            ->assertDontSee('SYSTEM ADMINISTRATOR VIEW');
    }

    // UM-03E.4B: independent status regression coverage.
    // Synthetic fixtures only; these tests do not approve
    // or exercise new account lifecycle operations.

    private function independentStatusFixture(
        bool $accountActive,
        bool $employmentActive,
        string $securityState,
        ?string $position = null
    ): User {
        $target = $this->account();

        DB::table('users')->where('id', $target->id)
            ->update(['is_active' => $accountActive]);

        $employeeValues = ['is_active' => $employmentActive];

        if ($position !== null) {
            $employeeValues['position'] = $position;
        }

        DB::table('employees')->where('id', $target->employee_id)
            ->update($employeeValues);

        $this->assertContains(
            $securityState,
            ['missing', 'restricted', 'unrestricted']
        );

        if ($securityState !== 'missing') {
            $restricted = $securityState === 'restricted';

            DB::table('kfos_login_security_states')->insert([
                'user_id' => $target->id,
                'failed_attempts' => $restricted ? 5 : 0,
                'restricted_at' => $restricted ? now() : null,
                'created_at' => now(),
                'updated_at' => now(),
            ]);
        }

        return $target->refresh();
    }

    private function statusRow($response, User $target): string
    {
        $response->assertOk();

        $matched = preg_match_all(
            '~<tr\b[^>]*>.*?</tr>~is',
            $response->getContent(),
            $rows
        );

        $this->assertNotFalse($matched);

        $identity = '<td>'.e($target->login_id).'</td>';

        $matchingRows = array_values(array_filter(
            $rows[0],
            fn ($row) => str_contains($row, $identity)
        ));

        $this->assertCount(1, $matchingRows);

        return $matchingRows[0];
    }

    private function assertIndependentStatus(
        string $row,
        bool $accountActive,
        bool $employmentActive,
        ?string $restriction
    ): void {
        $accountClass = $accountActive
            ? 'um-status-active'
            : 'um-status-inactive';

        $accountText = $accountActive ? 'Active' : 'Inactive';

        $this->assertMatchesRegularExpression(
            '~class="um-status-primary '.$accountClass
                .'">\s*'.$accountText.'\s*</span>~',
            $row
        );

        $this->assertStringContainsString(
            'Employment: '.($employmentActive ? 'Active' : 'Inactive'),
            $row
        );

        foreach ([
            'No recorded restriction',
            'Login restricted',
            'Not restricted',
        ] as $label) {
            if ($label === $restriction) {
                $this->assertStringContainsString($label, $row);
            } else {
                $this->assertStringNotContainsString($label, $row);
            }
        }
    }

    public function test_active_account_without_recorded_security_state(): void
    {
        $admin = $this->account(true);
        $target = $this->independentStatusFixture(true, true, 'missing');

        $this->login($admin);

        $response = $this->get(
            self::URL.'?q='.urlencode($target->login_id)
        );

        $response->assertOk()
            ->assertSee('Login Account Status');

        $this->assertIndependentStatus(
            $this->statusRow($response, $target),
            true,
            true,
            'No recorded restriction'
        );
    }

    public function test_active_account_can_display_login_restriction_separately(): void
    {
        $admin = $this->account(true);
        $target = $this->independentStatusFixture(true, true, 'restricted');

        $this->login($admin);

        $response = $this->get(
            self::URL.'?q='.urlencode($target->login_id)
        );

        $this->assertIndependentStatus(
            $this->statusRow($response, $target),
            true,
            true,
            'Login restricted'
        );
    }

    public function test_inactive_employment_and_account_with_unrestricted_state(): void
    {
        $admin = $this->account(true);
        $target = $this->independentStatusFixture(false, false, 'unrestricted');

        $this->login($admin);

        $response = $this->get(
            self::URL.'?q='.urlencode($target->login_id)
        );

        $this->assertIndependentStatus(
            $this->statusRow($response, $target),
            false,
            false,
            'Not restricted'
        );
    }

    public function test_inactive_account_retains_independent_login_restriction(): void
    {
        $admin = $this->account(true);
        $target = $this->independentStatusFixture(false, false, 'restricted');

        $this->login($admin);

        $response = $this->get(
            self::URL.'?q='.urlencode($target->login_id)
        );

        $this->assertIndependentStatus(
            $this->statusRow($response, $target),
            false,
            false,
            'Login restricted'
        );
    }

    public function test_provisional_delegate_view_omits_login_restriction_data(): void
    {
        $delegate = $this->account();
        $this->grantStatusPermission($delegate);

        $target = $this->independentStatusFixture(true, true, 'restricted');

        $this->login($delegate);

        $response = $this->get(
            self::URL.'?q='.urlencode($target->login_id)
        );

        $response->assertOk()
            ->assertViewHas('isAdministrator', false);

        $this->assertIndependentStatus(
            $this->statusRow($response, $target),
            true,
            true,
            null
        );

        $records = $response->viewData('users');

        $record = $records->first(
            fn ($item) => (int) $item->id === (int) $target->id
        );

        $this->assertNotNull($record);

        $this->assertFalse(
            property_exists($record, 'login_security_state_user_id')
        );

        $this->assertFalse(
            property_exists($record, 'login_restricted_at')
        );
    }

    public function test_active_filter_uses_account_status_not_login_restriction(): void
    {
        $admin = $this->account(true);
        $position = 'UM Status Filter '.strtoupper(Str::random(12));

        $active = $this->independentStatusFixture(
            true, true, 'restricted', $position
        );

        $inactive = $this->independentStatusFixture(
            false, true, 'unrestricted', $position
        );

        $this->login($admin);

        $all = $this->get(
            self::URL.'?status=all&q='.urlencode($position)
        );

        $this->statusRow($all, $active);
        $this->statusRow($all, $inactive);

        $response = $this->get(
            self::URL.'?status=active&q='.urlencode($position)
        );

        $this->assertIndependentStatus(
            $this->statusRow($response, $active),
            true,
            true,
            'Login restricted'
        );

        $response->assertDontSee(
            '<td>'.e($inactive->login_id).'</td>',
            false
        );
    }

    public function test_inactive_filter_uses_account_status_not_employment_status(): void
    {
        $admin = $this->account(true);
        $position = 'UM Employment Filter '.strtoupper(Str::random(12));

        $inactive = $this->independentStatusFixture(
            false, true, 'unrestricted', $position
        );

        $active = $this->independentStatusFixture(
            true, true, 'unrestricted', $position
        );

        $this->login($admin);

        $all = $this->get(
            self::URL.'?status=all&q='.urlencode($position)
        );

        $this->statusRow($all, $inactive);
        $this->statusRow($all, $active);

        $response = $this->get(
            self::URL.'?status=inactive&q='.urlencode($position)
        );

        $this->assertIndependentStatus(
            $this->statusRow($response, $inactive),
            false,
            true,
            'Not restricted'
        );

        $response->assertDontSee(
            '<td>'.e($active->login_id).'</td>',
            false
        );
    }

    public function test_viewing_independent_status_does_not_modify_target_records(): void
    {
        $admin = $this->account(true);
        $target = $this->independentStatusFixture(false, false, 'restricted');

        $snapshot = fn () => [
            'account' => (array) DB::table('users')
                ->where('id', $target->id)->first(),
            'employee' => (array) DB::table('employees')
                ->where('id', $target->employee_id)->first(),
            'security' => (array) DB::table('kfos_login_security_states')
                ->where('user_id', $target->id)->first(),
            'notifications' => DB::table('kfos_login_restriction_notifications')
                ->where('target_user_id', $target->id)
                ->orderBy('id')->get()
                ->map(fn ($record) => (array) $record)->all(),
        ];

        $this->login($admin);

        $before = $snapshot();

        $response = $this->get(
            self::URL.'?q='.urlencode($target->login_id)
        );

        $this->assertIndependentStatus(
            $this->statusRow($response, $target),
            false,
            false,
            'Login restricted'
        );

        $this->assertSame($before, $snapshot());
    }

    // UM-04H.2: disabled Add User presentation coverage.
    // These tests do not submit account creation requests
    // or establish backend validation and authorization.

    private function addUserPreviewHtml(): string
    {
        $this->login($this->account(true));

        $response = $this->get(self::CREATE_URL);
        $response->assertOk();

        return $response->getContent();
    }

    private function previewControl(
        string $html,
        string $id
    ): string {
        $pattern = '~<(?:input|select)\b[^>]*\bid="'
            .preg_quote($id, '~').'"[^>]*>~i';

        $matched = preg_match_all($pattern, $html, $matches);

        $this->assertSame(1, $matched);

        return $matches[0][0];
    }

    public function test_add_user_employee_selection_and_readonly_particulars(): void
    {
        $html = $this->addUserPreviewHtml();

        $search = $this->previewControl($html, 'employee_search');
        $selection = $this->previewControl($html, 'employee_selection');

        $this->assertStringContainsString(
            'Search by Employee ID or employee name',
            $search
        );

        foreach ([$search, $selection] as $control) {
            $this->assertMatchesRegularExpression(
                '~\sdisabled(?:\s|=|>)~i',
                $control
            );
        }

        $this->assertMatchesRegularExpression(
            '~<select\b[^>]*id="employee_selection"[^>]*>\s*'
                .'<option value="">Select an existing employee</option>'
                .'\s*</select>~is',
            $html
        );

        foreach ([
            'employee_id',
            'employee_name',
            'employee_position',
        ] as $id) {
            $control = $this->previewControl($html, $id);

            $this->assertMatchesRegularExpression(
                '~\sreadonly(?:\s|=|>)~i',
                $control
            );

            $this->assertDoesNotMatchRegularExpression(
                '~\s(?:name|value|required)\s*(?:=|>|\s)~i',
                $control
            );
        }

        $this->assertStringContainsString(
            'Employee particulars are read-only and must come from the selected Employee Master record.',
            $html
        );
    }

    public function test_add_user_username_is_independent_and_unverified(): void
    {
        $html = $this->addUserPreviewHtml();
        $username = $this->previewControl($html, 'username');

        foreach ([
            'minlength="4"',
            'maxlength="30"',
            'pattern="[A-Za-z0-9_\-]{4,30}"',
            'autocomplete="off"',
        ] as $attribute) {
            $this->assertStringContainsString(
                $attribute,
                $username
            );
        }

        foreach (['required', 'disabled'] as $attribute) {
            $this->assertMatchesRegularExpression(
                '~\s'.$attribute.'(?:\s|=|>)~i',
                $username
            );
        }

        $this->assertDoesNotMatchRegularExpression(
            '~\s(?:name|value)\s*=~i',
            $username
        );

        $this->assertStringContainsString(
            'Enter a Username manually, independently of the official Employee ID.',
            $html
        );

        $this->assertStringContainsString(
            'Username availability cannot be verified until Security backend integration is completed.',
            $html
        );
    }

    public function test_add_user_requires_one_initial_operational_role(): void
    {
        $html = $this->addUserPreviewHtml();
        $role = $this->previewControl($html, 'role_id');

        foreach (['required', 'disabled'] as $attribute) {
            $this->assertMatchesRegularExpression(
                '~\s'.$attribute.'(?:\s|=|>)~i',
                $role
            );
        }

        $this->assertDoesNotMatchRegularExpression(
            '~\smultiple(?:\s|=|>)~i',
            $role
        );

        $matched = preg_match(
            '~<select\b[^>]*id="role_id"[^>]*>'
                .'(.*?)</select>~is',
            $html,
            $options
        );

        $this->assertSame(1, $matched);

        $this->assertStringStartsWith(
            '<option value="">Choose an active role</option>',
            trim($options[1])
        );

        $this->assertDoesNotMatchRegularExpression(
            '~<option\b[^>]*\sselected(?:\s|=|>)~i',
            $options[1]
        );

        foreach ([
            'Select exactly one eligible active operational role for initial account creation.',
            'Protected Security roles remain subject to authorized assignment.',
            'Universal System Administrator membership is managed separately.',
        ] as $guidance) {
            $this->assertStringContainsString($guidance, $html);
        }
    }

    public function test_add_user_password_guidance_is_not_live_validation(): void
    {
        $html = $this->addUserPreviewHtml();

        foreach ([
            'new_password',
            'password_confirmation',
        ] as $id) {
            $control = $this->previewControl($html, $id);

            foreach ([
                'type="password"',
                'minlength="8"',
                'autocomplete="new-password"',
            ] as $attribute) {
                $this->assertStringContainsString(
                    $attribute,
                    $control
                );
            }

            foreach (['required', 'disabled'] as $attribute) {
                $this->assertMatchesRegularExpression(
                    '~\s'.$attribute.'(?:\s|=|>)~i',
                    $control
                );
            }

            $this->assertDoesNotMatchRegularExpression(
                '~\s(?:name|value)\s*=~i',
                $control
            );
        }

        foreach ([
            'Minimum eight characters.',
            'Uppercase and lowercase letters.',
            'At least one digit.',
            'At least one symbol.',
            'Password confirmation must match.',
            'Password validation is not available in this presentation preview.',
        ] as $guidance) {
            $this->assertStringContainsString($guidance, $html);
        }
    }

    public function test_add_user_preview_cannot_submit_or_claim_success(): void
    {
        $html = $this->addUserPreviewHtml();

        $matched = preg_match(
            '~<div id="kfos-add-user"[^>]*>'
                .'(.*?)</section>\s*</main>~is',
            $html,
            $preview
        );

        // Scope to the Add User controls without depending
        // on unrelated shared sidebar forms or scripts.
        if ($matched !== 1) {
            $matched = preg_match(
                '~<div id="kfos-add-user"[^>]*>'
                    .'(.*?)</fieldset>\s*'
                    .'<div class="um-create-actions">'
                    .'(.*?)</div>\s*</div>\s*</section>~is',
                $html,
                $preview
            );
        }

        $this->assertSame(1, $matched);

        $controls = $preview[0];

        $this->assertMatchesRegularExpression(
            '~<fieldset\b[^>]*\sdisabled(?:\s|=|>)~i',
            $controls
        );

        $this->assertMatchesRegularExpression(
            '~<button\b(?=[^>]*type="button")'
                .'(?=[^>]*\sdisabled(?:\s|=|>))'
                .'[^>]*>\s*Save User\s*</button>~is',
            $controls
        );

        $this->assertDoesNotMatchRegularExpression(
            '~<(?:form|script)\b~i',
            $controls
        );

        $this->assertDoesNotMatchRegularExpression(
            '~<(?:input|select)\b[^>]*\sname\s*=~i',
            $controls
        );

        foreach ([
            'fetch(',
            'FormData(',
            'type="submit"',
            'name="_token"',
        ] as $forbidden) {
            $this->assertStringNotContainsString(
                $forbidden,
                $controls
            );
        }

        $this->assertStringContainsString(
            'No account creation request can be submitted from this preview.',
            $controls
        );

        $this->assertStringContainsString(
            'Credentials must only be handed over manually through the approved secure channel after account creation is confirmed successful.',
            $controls
        );
    }
}
