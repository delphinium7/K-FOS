<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
  <title>K-FOS · Add User — SEC-UI-02 Preview</title>
  <style>
    :root {color-scheme:light;--ivory:#fbf7f3;--berry:#673149;--coral:#e8786c;--border:#e6dcd9;}
    * {box-sizing:border-box}body{margin:0;min-height:100vh;color:#312a2f;font:15px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif}
    header h1{font-size:27px;margin:4px 0}main{margin:20px auto;max-width:1160px}
    .small{font-size:13px;color:#665960}.panel{background:white;border:1px solid var(--border);border-radius:15px;padding:24px;margin-top:16px}
    .grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:16px}
    label{display:block;font-weight:650;color:var(--berry);margin-bottom:5px}input,select{width:100%;padding:11px;border:1px solid #bdaeb5;border-radius:8px;font:inherit;background:#fff;color:#312a2f}
    input:focus,select:focus{outline:2px solid var(--coral);outline-offset:1px}
    button{border:0;border-radius:8px;background:#ad4166;color:#fff;font:inherit;font-weight:700;padding:11px 18px;cursor:pointer}
    button:disabled{opacity:.5;cursor:not-allowed}.feedback{min-height:22px;margin-top:12px;color:#673149}.feedback.error{color:#9b2931}
    @media(max-width:700px){.grid{grid-template-columns:1fr}.panel{padding:17px}}
    @include('auth.partials.kfos-stage-security-css')
    /* UM-04C.1: independent presentation foundation. */
    .um-create-section{margin-top:20px}
    .um-create-section h3{color:var(--berry);font-size:17px;margin:0 0 14px}
    .um-create-section+.um-create-section{border-top:1px solid var(--border);padding-top:20px}
    .um-create-notice{margin:16px 0;padding:12px 14px;border:1px solid var(--border);border-radius:8px;background:var(--ivory);color:var(--berry)}
    .um-create-controls{border:0;padding:0;margin:0;min-width:0}
    .um-create-controls input:disabled,.um-create-controls select:disabled{background:#f5f1ef;color:#665960;opacity:1}
    .um-create-actions{margin-top:18px}
    /* UM-04C.3: Employee Master selection foundation. */
    .um-employee-picker{display:grid;gap:14px;margin-bottom:18px}
    .um-employee-picker .small{margin:0}
    .um-employee-picker-note{border-bottom:1px solid var(--border);padding-bottom:16px}
    /* UM-04D.1: authoritative employee particulars. */
    .um-employee-particulars{margin-top:14px}
    .um-employee-particulars h4{font-size:14px;color:var(--berry);margin:0 0 12px}
    .um-employee-particulars input[readonly]{background:#f5f1ef;color:#665960}
    .um-employee-particulars .small{margin:10px 0 0}
    /* UM-04E.1: independent manual Username. */
    .um-username-field{margin-bottom:18px}
    .um-username-field .small{margin:6px 0 0}
    /* UM-04F.1: initial operational role presentation. */
    .um-role-field{margin-bottom:18px}
    .um-role-field .small{margin:6px 0 0}
    .um-role-authority{padding:10px 12px;border:1px solid var(--border);border-radius:8px;background:var(--ivory)}
    /* UM-04G.1: validation and submission presentation. */
    .um-required-note{margin:0 0 14px}
    .um-password-guidance{margin-top:14px}
    .um-password-guidance h4{font-size:14px;color:var(--berry);margin:0 0 8px}
    .um-password-guidance ul{margin:0;padding-left:20px;color:#665960;font-size:13px;line-height:1.7}
    .um-submission-note{padding:12px 14px;border:1px solid var(--border);border-radius:8px;background:var(--ivory);margin-bottom:14px}
    .um-submission-note p{margin:6px 0 0}
    .um-handover-note{margin:12px 0 0}
  </style>
</head>
<body>
<div class="kfos-layout">
@include('auth.partials.kfos-stage-security-sidebar')
<div class="kfos-content">
<header>
  <div class="small">SECURITY / USER MANAGEMENT / ADD USER</div>
  <h1>Add User</h1>
  <div class="small">Create an employee login account from a verified existing Employee Master record</div>
  <a href="{{ route('kfos.security.users.ui.index') }}">Back to User Management</a>
</header>
<main>
  <section class="panel" aria-labelledby="add-user-heading">
    <h2 id="add-user-heading">Create Employee Login</h2>
    <p class="small">Only a genuine System Administrator may create accounts. An employee must already exist in the verified K-FOS Employee Master.</p>
    <p id="um-create-notice" class="um-create-notice" role="status">
      Account creation is temporarily unavailable pending Security backend integration.
    </p>
    <div id="kfos-add-user" aria-describedby="um-create-notice">
      <fieldset class="um-create-controls" disabled aria-label="Add User presentation preview">
        <section class="um-create-section" aria-labelledby="um-employee-details">
          <h3 id="um-employee-details">Employee Details</h3>
          <div class="um-employee-picker">
            <div>
              <label for="employee_search">Search existing employee</label>
              <input id="employee_search" type="search"
                placeholder="Search by Employee ID or employee name"
                autocomplete="off"
                aria-describedby="um-employee-picker-note" disabled>
            </div>
            <div>
              <label for="employee_selection">Select employee</label>
              <select id="employee_selection"
                aria-describedby="um-employee-picker-note" disabled>
                <option value="">Select an existing employee</option>
              </select>
            </div>
            <p id="um-employee-picker-note" class="small um-employee-picker-note">
              Employee search and selection are unavailable pending Employee Master integration.
            </p>
          </div>
          <div class="um-employee-particulars" aria-labelledby="um-particulars-heading">
            <h4 id="um-particulars-heading">Employee Master particulars</h4>
            <div class="grid">
              <div>
                <label for="employee_id">Official Employee ID</label>
                <input id="employee_id" type="text" readonly
                  placeholder="—" autocomplete="off"
                  aria-describedby="um-particulars-note">
              </div>
              <div>
                <label for="employee_name">Employee name</label>
                <input id="employee_name" type="text" readonly
                  placeholder="—" autocomplete="off"
                  aria-describedby="um-particulars-note">
              </div>
              <div>
                <label for="employee_position">Position</label>
                <input id="employee_position" type="text" readonly
                  placeholder="—" autocomplete="off"
                  aria-describedby="um-particulars-note">
              </div>
            </div>
            <p id="um-particulars-note" class="small">
              Employee particulars are read-only and must come from the selected Employee Master record.
            </p>
          </div>
        </section>
        <section class="um-create-section" aria-labelledby="um-account-details">
          <h3 id="um-account-details">Account Details</h3>
          <p class="small um-required-note">Fields marked * are mandatory for account creation.</p>
          <div class="um-username-field">
            <label for="username">Username *</label>
            <input id="username" type="text"
              placeholder="Enter username"
              minlength="4" maxlength="30"
              pattern="[A-Za-z0-9_\-]{4,30}"
              autocomplete="off" autocapitalize="none"
              spellcheck="false" required disabled
              aria-describedby="um-username-format um-username-availability">
            <p id="um-username-format" class="small">
              Enter a Username manually, independently of the official Employee ID.
              Use 4–30 characters: letters (A–Z, a–z), numbers (0–9), underscores and hyphens only.
            </p>
            <p id="um-username-availability" class="small">
              Username availability cannot be verified until Security backend integration is completed.
            </p>
          </div>
          <div class="um-role-field">
            <label for="role_id">Operational role *</label>
            <select id="role_id" required disabled
              aria-describedby="um-role-requirement um-role-authority">
          <option value="">Choose an active role</option>
          @foreach($roles as $role)<option value="{{ $role->id }}">{{ $role->name }}</option>@endforeach
        </select>
            <p id="um-role-requirement" class="small">
              Select exactly one eligible active operational role for initial account creation.
            </p>
            <p id="um-role-authority" class="small um-role-authority">
              Protected Security roles remain subject to authorized assignment.
              Universal System Administrator membership is managed separately.
            </p>
          </div>
          <div class="grid">
            <div>
              <label for="new_password">Initial password *</label>
              <input id="new_password" type="password"
                required minlength="8" autocomplete="new-password"
                aria-describedby="um-password-requirements" disabled>
            </div>
            <div>
              <label for="password_confirmation">Confirm initial password *</label>
              <input id="password_confirmation" type="password"
                required minlength="8" autocomplete="new-password"
                aria-describedby="um-password-requirements" disabled>
            </div>
          </div>
          <div id="um-password-requirements" class="um-password-guidance">
            <h4>Password requirements</h4>
            <ul>
              <li>Minimum eight characters.</li>
              <li>Uppercase and lowercase letters.</li>
              <li>At least one digit.</li>
              <li>At least one symbol.</li>
              <li>Password confirmation must match.</li>
            </ul>
            <p class="small">Password validation is not available in this presentation preview.</p>
          </div>
        </section>
      </fieldset>
      <div class="um-create-actions">
        <div id="um-submission-note" class="um-submission-note">
          <strong>Account creation unavailable</strong>
          <p class="small">Employee eligibility, Username availability, role authorization and password validation require Security backend integration.</p>
          <p class="small">No account creation request can be submitted from this preview.</p>
        </div>
        <button type="button" disabled
          aria-describedby="um-create-notice um-submission-note">Save User</button>
        <p class="small um-handover-note">
          Credentials must only be handed over manually through the approved secure channel after account creation is confirmed successful.
        </p>
      </div>
    </div>
  </section>
</main>
</div>
</div>
</body>
</html>
