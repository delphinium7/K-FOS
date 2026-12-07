<?php

/**
 * Step 16 synthetic HTTP contract is OFF by default. No environment flag.
 * Tests opt in within isolated kfos_test process only; routes never mounted.
 */
return [
    'synthetic_http_contract_enabled' => false,
];
