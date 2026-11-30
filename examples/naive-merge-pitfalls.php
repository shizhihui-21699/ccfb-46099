<?php

declare(strict_types=1);

/**
 * Demonstration: why PHP's built-in array merge idioms cannot implement a
 * "tenant may only tighten" policy merge, and how the schema-driven merger
 * in this module handles the same malicious inputs.
 *
 * Run: php examples/naive-merge-pitfalls.php
 */

require __DIR__ . '/../autoload.php';

use SecurityPolicy\BaselineLoader;
use SecurityPolicy\PolicyService;

$section = static function (string $title): void {
    fwrite(STDOUT, "\n" . str_repeat('=', 72) . "\n{$title}\n" . str_repeat('-', 72) . "\n");
};

/* ------------------------------------------------------------------ */
/* The same mini "baseline" expressed as plain arrays for the naive    */
/* merge demonstrations.                                                */
/* ------------------------------------------------------------------ */

$baseline = [
    'password_required' => true,          // hard requirement
    'max_expiry_days' => 30,              // upper bound
    'allowed_scopes' => ['tenant', 'team'], // whitelist
];

$section('Pitfall 1: array_merge() renumbers numeric keys');

$tenant = ['allowed_scopes' => [0 => 'public']]; // attacker-controlled list
$merged = array_merge($baseline, $tenant);
fwrite(STDOUT, "baseline whitelist : " . json_encode($baseline['allowed_scopes']) . "\n");
fwrite(STDOUT, "tenant sent        : " . json_encode($tenant['allowed_scopes']) . "\n");
fwrite(STDOUT, "array_merge result : " . json_encode($merged['allowed_scopes']) . "\n");
fwrite(STDOUT, "=> 'public' (disabled by baseline) is now live; positional data lost its meaning\n");

$section('Pitfall 2: + keeps the LEFT side, so tenant tightening silently vanishes');

$strictTenant = ['max_expiry_days' => 7]; // legitimate tightening
$plus = $baseline + $strictTenant;
fwrite(STDOUT, "tenant wants max_expiry_days=7, result after + : {$plus['max_expiry_days']}\n");
fwrite(STDOUT, "=> a legal stricter value never takes effect (and flipping sides flips security)\n");

$section('Pitfall 3: array_merge_recursive() turns a scalar into an array');

$recursiveTenant = ['password_required' => false];
$recursive = array_merge_recursive($baseline, $recursiveTenant);
fwrite(STDOUT, "password_required after recursive merge : " . json_encode($recursive['password_required']) . "\n");
fwrite(STDOUT, "=> downstream if (\$policy['password_required']) now sees a truthy array and misbehaves\n");

$section('Pitfall 4: empty / string-zero / nested values erase restrictions');

foreach ([null, '', '0', ['nested' => 1]] as $poison) {
    $wiped = array_merge($baseline, ['password_required' => $poison]);
    fwrite(STDOUT, "password_required <= " . str_pad(var_export($poison, true), 22)
        . " => stored value " . json_encode($wiped['password_required']) . "\n");
}
fwrite(STDOUT, "=> null/empty erase the hard requirement; '0' compares loosely to false; nested data breaks readers\n");

/* ------------------------------------------------------------------ */
/* Same attacks against the real module                                */
/* ------------------------------------------------------------------ */

$section('The same inputs through the schema-driven merger');

$service = PolicyService::fromBaselineFile(__DIR__ . '/../baselines/platform-baseline.json');

$attacks = [
    'disable password requirement' => ['external_link' => ['password_required' => false]],
    'string-zero as minimum'       => ['password_policy' => ['min_length' => '0']],
    'null out a required set'      => ['password_policy' => ['required_character_classes' => null]],
    'add public scope'             => ['external_link' => ['allowed_scopes' => ['tenant', 'public']]],
    'raise the expiry ceiling'     => ['external_link' => ['max_expiry_days' => 999]],
    'nest an object at a leaf'     => ['external_link' => ['password_required' => ['x' => 1]]],
];

foreach ($attacks as $label => $policy) {
    [$effective, $violations] = $service->dryRun('demo-tenant', $policy);
    fwrite(STDOUT, "\nattack: {$label}\n");
    foreach ($violations as $violation) {
        fwrite(STDOUT, "  rejected [{$violation->code}] {$violation->path}: {$violation->message}\n");
    }
    fwrite(STDOUT, "  effective external_link.password_required = "
        . var_export($effective->get('external_link.password_required'), true) . "\n");
    fwrite(STDOUT, "  effective password_policy.min_length       = "
        . json_encode($effective->get('password_policy.min_length')) . "\n");
}

$section('Legitimate tightening still works');

$effective = $service->evaluate('demo-tenant', [
    'external_link' => ['max_expiry_days' => 7, 'allowed_scopes' => ['team']],
    'password_policy' => ['min_length' => 16],
]);
fwrite(STDOUT, "max_expiry_days = {$effective->get('external_link.max_expiry_days')} (baseline 30)\n");
fwrite(STDOUT, "allowed_scopes  = " . json_encode($effective->get('external_link.allowed_scopes')) . "\n");
fwrite(STDOUT, "min_length      = {$effective->get('password_policy.min_length')} (baseline 12)\n");
fwrite(STDOUT, "fingerprint     = {$effective->fingerprint()}\n");
