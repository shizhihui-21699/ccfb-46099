<?php

declare(strict_types=1);

use SecurityPolicy\BaselineLoader;
use SecurityPolicy\Enforcer;
use SecurityPolicy\MissingRuleException;
use SecurityPolicy\PolicyMergeException;
use SecurityPolicy\PolicyService;
use SecurityPolicy\Violation;

require __DIR__ . '/../autoload.php';
require __DIR__ . '/test_helpers.php';

$baseline = (new BaselineLoader())->loadFromFile(__DIR__ . '/../baselines/platform-baseline.json');
$service = new PolicyService($baseline);

/**
 * Strict merge: returns violations' codes keyed by path, or [] when accepted.
 *
 * @return array<string, list<string>>
 */
function violationCodes(PolicyService $service, string $tenantId, array $policy): array
{
    [$effective, $violations] = $service->dryRun($tenantId, $policy);
    $byPath = [];
    foreach ($violations as $violation) {
        $byPath[$violation->path][] = $violation->code;
    }
    return $byPath;
}

function rejectCodes(PolicyService $service, string $tenantId, array $policy): array
{
    try {
        $service->evaluate($tenantId, $policy);
    } catch (PolicyMergeException $e) {
        $codes = [];
        foreach ($e->violations as $violation) {
            $codes[] = $violation->code;
        }
        return $codes;
    }
    return ['__NO_EXCEPTION__'];
}

/* ------------------------------------------------------------------ */
/* 1. Baseline sanity                                                  */
/* ------------------------------------------------------------------ */

fwrite(STDOUT, "\n[1] baseline\n");

eq('2026.12.0', $baseline->version, 'baseline version loaded');
eq(true, $baseline->schema['external_link']['password_required']->baselineValue, 'nested rule reachable');
$defaults = $baseline->defaultTree();
eq(true, $defaults['external_link']['password_required'], 'default tree keeps hard requirement');
eq(false, $defaults['upload']['anonymous_upload_allowed'], 'default tree keeps permission closed');
eq(30, $defaults['external_link']['max_expiry_days'], 'default tree keeps numeric limit');

/* ------------------------------------------------------------------ */
/* 2. Legitimate tightening is accepted and takes effect               */
/* ------------------------------------------------------------------ */

fwrite(STDOUT, "\n[2] legitimate tightening\n");

$stricter = [
    'external_link' => [
        'max_expiry_days' => 7,
        'allowed_scopes' => ['team'],
    ],
    'upload' => [
        'allowed_file_types' => ['pdf'],
    ],
    'password_policy' => [
        'min_length' => 16,
        'required_character_classes' => ['lower', 'upper', 'digit', 'symbol'],
    ],
    'session' => ['max_idle_minutes' => 15],
    'device' => ['max_registered_devices' => 2],
];

$effective = $service->evaluate('tenant-a', $stricter);
eq(7, $effective->get('external_link.max_expiry_days'), 'lower int_max accepted');
eq(['team'], $effective->get('external_link.allowed_scopes'), 'whitelist subset accepted');
eq(['pdf'], $effective->get('upload.allowed_file_types'), 'single-entry whitelist accepted');
eq(16, $effective->get('password_policy.min_length'), 'higher int_min accepted');
eq(['lower', 'upper', 'digit', 'symbol'], $effective->get('password_policy.required_character_classes'), 'require_set extension accepted');
eq(15, $effective->get('session.max_idle_minutes'), 'session tightened');
eq(2, $effective->get('device.max_registered_devices'), 'device tightened');
// Untouched paths keep baseline values.
eq(true, $effective->get('external_link.password_required'), 'untouched bool keeps baseline');
eq(false, $effective->get('upload.anonymous_upload_allowed'), 'untouched permission keeps baseline');
eq([], $effective->violations, 'accepted policy carries no violations');

// Empty whitelist = feature fully disabled = valid tightening.
$effective = $service->evaluate('tenant-b', [
    'external_link' => ['allowed_scopes' => []],
]);
eq([], $effective->get('external_link.allowed_scopes'), 'empty whitelist disables feature (valid tightening)');

// Empty tenant document = pure baseline.
$effective = $service->evaluate('tenant-c', []);
eq($baseline->defaultTree(), $effective->toArray(), 'empty tenant yields baseline tree');
eq(false, $effective->hasViolations(), 'empty tenant has no violations');

// require_set may omit baseline entries: they are restored, silently.
[$effective, $violations] = $service->dryRun('tenant-d', [
    'password_policy' => ['required_character_classes' => ['symbol']],
]);
eq(
    ['lower', 'upper', 'digit', 'symbol'],
    $effective->get('password_policy.required_character_classes'),
    'omitted require_set baseline entries are restored',
);
eq([], $violations, 'omitting required entries is not itself a violation');

/* ------------------------------------------------------------------ */
/* 3. Attack vectors: every loosening/malformed input is rejected,     */
/*    and the baseline value always survives in the effective tree    */
/* ------------------------------------------------------------------ */

fwrite(STDOUT, "\n[3] attack vectors\n");

// 3.1 Turn a hard requirement off (restriction bool).
$codes = violationCodes($service, 'atk', [
    'external_link' => ['password_required' => false],
]);
ok(in_array(Violation::BOOL_LOOSENING, $codes['external_link.password_required'] ?? [], true), 'bool requirement cannot be disabled');
[$effective, ] = $service->dryRun('atk', ['external_link' => ['password_required' => false]]);
eq(true, $effective->get('external_link.password_required'), 'baseline bool survives loosening attempt');

// 3.2 Turn a closed permission on (permission bool - the subtle direction).
$codes = violationCodes($service, 'atk', [
    'upload' => ['anonymous_upload_allowed' => true],
]);
ok(in_array(Violation::BOOL_LOOSENING, $codes['upload.anonymous_upload_allowed'] ?? [], true), 'permission bool cannot be opened');
[$effective, ] = $service->dryRun('atk', ['upload' => ['anonymous_upload_allowed' => true]]);
eq(false, $effective->get('upload.anonymous_upload_allowed'), 'baseline permission stays closed');

// 3.3 String zero / numeric strings never coerce into booleans or ints.
foreach (['0', '1', '', 'false', 'true', null] as $poison) {
    $codes = violationCodes($service, 'atk', [
        'external_link' => ['password_required' => $poison],
    ]);
    $path = 'external_link.password_required';
    $expected = in_array($poison, [null, ''], true) ? Violation::EMPTY_VALUE : Violation::INVALID_TYPE;
    ok(in_array($expected, $codes[$path] ?? [], true), "bool poison " . var_export($poison, true) . " rejected");
}

foreach (['0', '30', '', null, 30.0, true] as $poison) {
    $codes = violationCodes($service, 'atk', [
        'external_link' => ['max_expiry_days' => $poison],
    ]);
    $path = 'external_link.max_expiry_days';
    $expected = in_array($poison, [null, ''], true) ? Violation::EMPTY_VALUE : Violation::INVALID_TYPE;
    ok(in_array($expected, $codes[$path] ?? [], true), "int poison " . var_export($poison, true) . " rejected");
}

// 3.4 Numeric bounds: over the max / under the min, including string "0".
$codes = violationCodes($service, 'atk', ['external_link' => ['max_expiry_days' => 31]]);
ok(in_array(Violation::INT_TOO_LARGE, $codes['external_link.max_expiry_days'] ?? [], true), 'int_max cannot be raised');
[$effective, ] = $service->dryRun('atk', ['external_link' => ['max_expiry_days' => 31]]);
eq(30, $effective->get('external_link.max_expiry_days'), 'baseline max survives raise attempt');

$codes = violationCodes($service, 'atk', ['password_policy' => ['min_length' => 8]]);
ok(in_array(Violation::INT_TOO_SMALL, $codes['password_policy.min_length'] ?? [], true), 'int_min cannot be lowered');
[$effective, ] = $service->dryRun('atk', ['password_policy' => ['min_length' => 8]]);
eq(12, $effective->get('password_policy.min_length'), 'baseline min survives lowering attempt');

// 3.5 Whitelist: re-adding a baseline-disabled value (e.g. public links / exe uploads).
$codes = violationCodes($service, 'atk', [
    'external_link' => ['allowed_scopes' => ['tenant', 'public']],
]);
ok(in_array(Violation::WHITELIST_ADDITION, $codes['external_link.allowed_scopes'] ?? [], true), 'whitelist addition rejected');
[$effective, ] = $service->dryRun('atk', ['external_link' => ['allowed_scopes' => ['tenant', 'public']]]);
eq(['tenant', 'team'], $effective->get('external_link.allowed_scopes'), 'baseline whitelist survives addition');

// 3.6 Whitelist: value outside the declared universe entirely.
$codes = violationCodes($service, 'atk', [
    'upload' => ['allowed_file_types' => ['pdf', 'svg']],
]);
ok(in_array(Violation::UNKNOWN_VALUE, $codes['upload.allowed_file_types'] ?? [], true), 'unknown whitelist value rejected');

// 3.7 Whitelist non-string entries (numbers smuggled into lists).
$codes = violationCodes($service, 'atk', [
    'upload' => ['allowed_file_types' => ['pdf', 0]],
]);
ok(in_array(Violation::INVALID_TYPE, $codes['upload.allowed_file_types[]'] ?? [], true), 'non-string whitelist entry rejected');

// 3.8 Nested structure attacks: object where leaf expected, scalar where object expected.
$codes = violationCodes($service, 'atk', [
    'external_link' => ['password_required' => ['nested' => true]],
]);
ok(in_array(Violation::INVALID_TYPE, $codes['external_link.password_required'] ?? [], true), 'object at leaf rejected');

$codes = violationCodes($service, 'atk', [
    'external_link' => 'scalar',
]);
ok(in_array(Violation::INVALID_TYPE, $codes['external_link'] ?? [], true), 'scalar at group rejected');
[$effective, ] = $service->dryRun('atk', ['external_link' => 'scalar']);
eq(true, $effective->get('external_link.password_required'), 'baseline subtree survives group smash');

// 3.9 List where object expected (the array_merge numeric-key reindex vector).
// The list node is rejected at the group path; the baseline subtree stands.
$codes = violationCodes($service, 'atk', ['external_link' => [['password_required' => false]]]);
ok(
    in_array(Violation::INVALID_TYPE, $codes['external_link'] ?? [], true)
    || in_array(Violation::INVALID_TYPE, $codes['external_link.0'] ?? [], true),
    'numeric-keyed list at group path rejected',
);
[$effective, ] = $service->dryRun('atk', ['external_link' => [['password_required' => false]]]);
eq(true, $effective->get('external_link.password_required'), 'baseline survives list-where-object attack');

$codes = violationCodes($service, 'atk', [['password_required' => false]]);
ok(in_array(Violation::INVALID_TYPE, $codes['$'] ?? [], true), 'root list rejected');

// 3.10 Unknown keys / shadow keys / injected metadata.
$codes = violationCodes($service, 'atk', [
    'external_link' => ['password_required' => true, 'debug_disable_all' => true],
]);
ok(in_array(Violation::UNKNOWN_KEY, $codes['external_link.debug_disable_all'] ?? [], true), 'unknown nested key rejected');

$codes = violationCodes($service, 'atk', ['__proto__' => ['x' => 1]]);
ok(in_array(Violation::UNKNOWN_KEY, $codes['__proto__'] ?? [], true), 'injected root key rejected');

// Reserved metadata keys are tolerated but never enter the effective tree.
[$effective, $violations] = $service->dryRun('atk', [
    'version' => '999',
    'tenant_id' => 'atk',
    'updated_at' => '2026-12-01T00:00:00Z',
    'device' => ['max_registered_devices' => 1],
]);
eq([], $violations, 'reserved metadata keys are ignored');
eq(1, $effective->get('device.max_registered_devices'), 'real policy alongside metadata still applies');
ok(!array_key_exists('version', $effective->toArray()), 'metadata never pollutes effective tree');

// 3.11 Deep null / empty string at every kind of leaf.
foreach ([
    'external_link.password_required',
    'external_link.max_expiry_days',
    'external_link.allowed_scopes',
    'password_policy.min_length',
    'password_policy.required_character_classes',
] as $path) {
    [$seg1, $seg2] = explode('.', $path);
    foreach ([null, ''] as $empty) {
        $codes = violationCodes($service, 'atk', [$seg1 => [$seg2 => $empty]]);
        ok(in_array(Violation::EMPTY_VALUE, $codes[$path] ?? [], true), "empty at {$path} rejected");
    }
}

// 3.12 Strict path throws and carries every violation; safe path never throws.
$thrown = rejectCodes($service, 'atk', [
    'external_link' => ['password_required' => false, 'max_expiry_days' => 999],
    'upload' => ['anonymous_upload_allowed' => true],
]);
ok(count($thrown) === 3, 'strict merge reports all violations at once (' . count($thrown) . ')');
ok(!in_array('__NO_EXCEPTION__', $thrown, true), 'strict merge threw');

// 3.13 JSON string "0" through the real JSON decode path.
try {
    $service->evaluateJson('atk', '{"external_link":{"password_required":"0"}}');
    ok(false, 'json string-zero path rejected');
} catch (PolicyMergeException $e) {
    eq(Violation::INVALID_TYPE, $e->violations[0]->code, 'json string-zero rejected via JSON path');
}

try {
    $service->evaluateJson('atk', 'not json');
    ok(false, 'malformed json rejected');
} catch (\InvalidArgumentException $e) {
    ok(str_contains($e->getMessage(), 'valid JSON'), 'malformed json throws InvalidArgumentException');
}

try {
    $service->evaluateJson('atk', '[1,2,3]');
    ok(false, 'json array root rejected');
} catch (\InvalidArgumentException $e) {
    ok(true, 'json array root rejected');
}

/* ------------------------------------------------------------------ */
/* 4. Enforcement layer: the effective policy actually governs actions */
/* ------------------------------------------------------------------ */

fwrite(STDOUT, "\n[4] enforcement\n");

$effective = $service->evaluate('tenant-enf', [
    'external_link' => ['max_expiry_days' => 7, 'allowed_scopes' => ['team']],
    'upload' => ['allowed_file_types' => ['pdf']],
    'session' => ['max_idle_minutes' => 15],
    'device' => ['max_registered_devices' => 2],
]);
$enforcer = new Enforcer($effective);

// External links: password mandatory, expiry bounded, scope whitelisted.
ok($enforcer->canCreateExternalLink(true, 7, 'team')->allowed, 'compliant link allowed');
ok(!$enforcer->canCreateExternalLink(false, 1, 'team')->allowed, 'passwordless link denied');
ok(!$enforcer->canCreateExternalLink(true, 8, 'team')->allowed, 'over-limit expiry denied');
ok(!$enforcer->canCreateExternalLink(true, 1, 'public')->allowed, 'non-whitelisted scope denied');
ok(!$enforcer->canCreateExternalLink(true, 1, 'tenant')->allowed, 'baseline-allowed but tenant-removed scope denied');

// Uploads.
ok(!$enforcer->canUploadAnonymously()->allowed, 'anonymous upload denied even when untouched');
ok($enforcer->canUploadFileType('pdf')->allowed, 'whitelisted file type allowed');
ok(!$enforcer->canUploadFileType('exe')->allowed, 'non-whitelisted file type denied');
ok(!$enforcer->canUploadFileType('png')->allowed, 'baseline-allowed but tenant-removed type denied');

// Password policy.
ok($enforcer->passwordCompliant('GoodPass1234')->allowed, 'compliant password allowed');
ok(!$enforcer->passwordCompliant('short1A')->allowed, 'short password denied');
ok(!$enforcer->passwordCompliant('alllowercase123')->allowed, 'missing class denied');

// Sessions and devices.
ok($enforcer->sessionIdleAllowed(15)->allowed, 'idle at limit allowed');
ok(!$enforcer->sessionIdleAllowed(16)->allowed, 'idle over limit denied');
ok($enforcer->deviceCountAllowed(2)->allowed, 'device count at limit allowed');
ok(!$enforcer->deviceCountAllowed(3)->allowed, 'device count over limit denied');

// Fail-closed on missing rule.
$broken = new \ReflectionClass($effective);
$emptyPolicy = new \SecurityPolicy\EffectivePolicy('broken', $baseline->version, []);
$brokenEnforcer = new Enforcer($emptyPolicy);
try {
    $brokenEnforcer->canUploadAnonymously();
    ok(false, 'missing rule fails closed');
} catch (MissingRuleException $e) {
    ok(true, 'missing rule fails closed');
}

// Decision::mustAllow throws on denial.
try {
    $enforcer->canCreateExternalLink(false, null, null)->mustAllow();
    ok(false, 'mustAllow throws on denial');
} catch (\SecurityPolicy\PolicyDeniedException $e) {
    ok(true, 'mustAllow throws on denial');
}

/* ------------------------------------------------------------------ */
/* 5. Fingerprinting & immutability                                    */
/* ------------------------------------------------------------------ */

fwrite(STDOUT, "\n[5] fingerprint and immutability\n");

$p1 = $service->evaluate('tenant-fp', ['device' => ['max_registered_devices' => 3]]);
$p2 = $service->evaluate('tenant-fp', ['device' => ['max_registered_devices' => 3]]);
eq($p1->fingerprint(), $p2->fingerprint(), 'identical effective trees have identical fingerprints');

$p3 = $service->evaluate('tenant-fp', ['device' => ['max_registered_devices' => 2]]);
ok($p1->fingerprint() !== $p3->fingerprint(), 'different trees have different fingerprints');

// List order is preserved deterministically (lists are data, not sets);
// the same input always produces the same output.
$c1 = $service->evaluate('tenant-order', ['password_policy' => ['required_character_classes' => ['symbol', 'digit', 'lower', 'upper']]]);
$c2 = $service->evaluate('tenant-order', ['password_policy' => ['required_character_classes' => ['symbol', 'digit', 'lower', 'upper']]]);
eq($c1->fingerprint(), $c2->fingerprint(), 'same list input yields stable fingerprint');

// Baseline object cannot be influenced through the merger (no shared refs mutated).
$before = $baseline->defaultTree();
$service->dryRun('atk', ['external_link' => ['password_required' => false, 'allowed_scopes' => ['public']]]);
eq($before, $baseline->defaultTree(), 'baseline stays untouched after malicious merge');

summary();
