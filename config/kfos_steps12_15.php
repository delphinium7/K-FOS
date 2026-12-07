<?php

/** All Step 12–15 foundations remain OFF until independently authorized.
 * No external route, mail transport, production migration or commit is mounted.
 * Synthetic tests use per-process config and test-only evidence adapters.
 */
return [
    'recovery_core_enabled' => false,
    'audit_path_gate_enabled' => false,
    'protected_change_gate_enabled' => false,
    // These URL prefixes are intentionally NOT set in the repository. They
    // must be protected HTTPS routes that actually exist before real delivery.
    'verification_url' => null,
    'password_reset_url' => null,
];
