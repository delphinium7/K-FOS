<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>K-FOS · Edit User — UM-05 Preview</title>
    <style>
        :root {
            color-scheme:light;
            --ivory:#fbf7f3;
            --coral:#e8786c;
            --rose:#f8e3e0;
            --berry:#673149;
            --ink:#312a2f;
            --muted:#665960;
            --border:#e6dcd9;
        }

        * { box-sizing:border-box; }

        body {
            margin:0;
            min-height:100vh;
            background:var(--ivory);
            color:var(--ink);
            font:15px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif;
        }

        header {
            padding:20px max(22px,calc((100vw - 1160px)/2));
            background:var(--berry);
            color:white;
        }

        header a { color:white; }

        h1 { font-size:24px; margin:4px 0 0; }

        h2 {
            color:var(--berry);
            font-size:19px;
            margin:0 0 16px;
        }

        main {
            width:min(1160px,calc(100% - 32px));
            margin:24px auto 60px;
        }

        .eyebrow {
            font-size:12px;
            font-weight:700;
            letter-spacing:.06em;
            text-transform:uppercase;
        }

        .panel {
            border:1px solid var(--border);
            border-radius:15px;
            background:white;
            padding:24px;
            margin:18px 0;
            box-shadow:0 3px 18px #6731490d;
        }

        .small {
            color:var(--muted);
            font-size:13px;
        }

        @include('auth.partials.kfos-stage-security-css')

        .kfos-content .um-page-header {
            display:flex;
            justify-content:space-between;
            align-items:flex-start;
            gap:16px;
        }

        .um-header-context {
            display:flex;
            flex-direction:column;
            align-items:flex-end;
            text-align:right;
            gap:5px;
        }

        .um-breadcrumb {
            font-size:11px;
            font-weight:600;
            color:#78808d;
        }

        .um-admin-label {
            font-size:11px;
            font-weight:700;
            color:#8f3555;
        }

        .um-detail-grid {
            display:grid;
            grid-template-columns:repeat(2,minmax(0,1fr));
            gap:16px;
            margin:0;
        }

        .um-detail-field {
            min-width:0;
        }

        .um-detail-field dt {
            color:var(--berry);
            font-size:13px;
            font-weight:650;
            margin-bottom:5px;
        }

        .um-detail-field dd {
            margin:0;
            padding:11px 12px;
            min-height:44px;
            border:1px solid var(--border);
            border-radius:8px;
            background:var(--ivory);
            overflow-wrap:anywhere;
        }

        .um-status-active {
            color:#247348;
            font-weight:700;
        }

        .um-status-inactive,
        .um-status-restricted {
            color:#9b2931;
            font-weight:700;
        }

        .um-detail-actions {
            display:flex;
            justify-content:space-between;
            align-items:center;
            flex-wrap:wrap;
            gap:12px;
            margin-top:24px;
        }

        .um-back-action {
            display:inline-flex;
            padding:10px 15px;
            border:1px solid var(--berry);
            border-radius:8px;
            color:var(--berry);
            text-decoration:none;
            font-weight:650;
        }

        .um-back-action:hover {
            background:var(--rose);
        }

        .um-back-action:focus-visible {
            outline:2px solid var(--coral);
            outline-offset:2px;
        }

        .um-edit-action {
            padding:10px 15px;
            border:0;
            border-radius:8px;
            background:var(--berry);
            color:white;
            font:inherit;
            font-weight:650;
        }

        .um-edit-action:disabled {
            opacity:.53;
            cursor:not-allowed;
        }

        @media (max-width:700px) {
            .um-detail-grid {
                grid-template-columns:1fr;
            }

            .kfos-content .um-page-header {
                flex-wrap:wrap;
            }

            .um-header-context {
                width:100%;
            }

            .panel {
                padding:17px;
            }
        }

        .um-role-select {
            display:block;
            width:100%;
            min-height:44px;
            padding:10px 12px;
            border:1px solid var(--border);
            border-radius:8px;
            background:white;
            color:var(--ink);
            font:inherit;
        }

        .um-role-select:focus-visible {
            outline:2px solid var(--coral);
            outline-offset:2px;
        }

        .um-role-guidance {
            padding:12px;
            border-left:3px solid var(--coral);
            background:var(--ivory);
            color:var(--muted);
            font-size:13px;
        }

        .um-role-field {
            margin-top:18px;
        }

        .um-role-field label {
            display:block;
            margin-bottom:6px;
            color:var(--berry);
            font-size:13px;
            font-weight:650;
        }

    </style>
</head>
<body>
<div class="kfos-layout">
    @include('auth.partials.kfos-stage-security-sidebar')

    <div class="kfos-content">
        <header class="um-page-header">
            <div>
                <div class="eyebrow">
                    K-FOS · Local development preview
                </div>
                <h1>Edit User</h1>
            </div>

            <div class="um-header-context">
                <div class="um-breadcrumb">
                    SECURITY / USER MANAGEMENT
                </div>

                @if ($isAdministrator)
                    <div class="um-admin-label">
                        SYSTEM ADMINISTRATOR VIEW
                    </div>
                @endif
            </div>
        </header>

        <main>
            <section class="panel"
                     aria-labelledby="employee-particulars-heading">

                <h2 id="employee-particulars-heading">
                    Employee Particulars
                </h2>

                <dl class="um-detail-grid">
                    <div class="um-detail-field">
                        <dt>Employee ID</dt>
                        <dd>{{ $account->official_employee_id }}</dd>
                    </div>

                    <div class="um-detail-field">
                        <dt>Employee Name</dt>
                        <dd>{{ $account->employee_name }}</dd>
                    </div>

                    <div class="um-detail-field">
                        <dt>Position</dt>
                        <dd>{{ $account->position }}</dd>
                    </div>

                    <div class="um-detail-field">
                        <dt>Employment Status</dt>
                        <dd class="{{ $account->employment_is_active ? 'um-status-active' : 'um-status-inactive' }}">
                            {{ $account->employment_is_active ? 'Active' : 'Inactive' }}
                        </dd>
                    </div>
                </dl>

                <p class="small">
                    Employee particulars are read-only.
                    Employee Master remains the authoritative source.
                </p>
            </section>

            <section class="panel"
                     aria-labelledby="role-assignment-heading">

                <h2 id="role-assignment-heading">
                    Operational Role Assignment
                </h2>

                <dl class="um-detail-grid">
                    <div class="um-detail-field">
                        <dt>Current Operational Role</dt>
                        <dd>
                            {{ $account->role_name ?: 'Not assigned' }}
                        </dd>
                    </div>

                    <div class="um-detail-field">
                        <dt>Login Account Status</dt>
                        <dd class="{{ $account->is_active ? 'um-status-active' : 'um-status-inactive' }}">
                            {{ $account->is_active ? 'Active' : 'Inactive' }}
                        </dd>
                    </div>
                </dl>

                <div class="um-role-field">
                    <label for="proposed-role">
                        Proposed Operational Role
                    </label>

                    <select id="proposed-role"
                            class="um-role-select"
                            aria-describedby="um-role-guidance">

                        <option value="keep" selected>
                            Keep current role
                        </option>

                        @if ($canReceiveRole)
                            @foreach ($roles as $role)
                                @if ((int) $role->id !== (int) $account->operational_role_id)
                                    <option value="role:{{ $role->id }}">
                                        {{ $role->name }}
                                    </option>
                                @endif
                            @endforeach
                        @endif

                        @if ($account->operational_role_id !== null)
                            <option value="remove">
                                Remove operational role
                            </option>
                        @endif
                    </select>
                </div>

                @if (! $canReceiveRole)
                    <p class="um-role-guidance">
                        A new operational role cannot be assigned
                        while the login account or employment
                        is inactive.
                    </p>
                @endif

                <p id="um-role-guidance" class="small">
                    The current role remains unchanged unless
                    a separately authorized role change is
                    successfully committed.
                </p>

                <p class="um-role-guidance">
                    This is a presentation-only development preview.
                    Role selections do not modify the employee account.
                    Actual role-changing submission is unavailable.
                </p>

                <div class="um-detail-actions">
                    <a class="um-back-action"
                       href="{{ route('kfos.security.users.ui.show', ['user' => $account->id]) }}">
                        Back to User Details
                    </a>

                    <button type="button"
                            id="um-save-user"
                            class="um-edit-action"
                            disabled>
                        Save User
                    </button>
                </div>
            </section>
        </main>
    </div>
</div>
</body>
</html>
