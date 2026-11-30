<?php

declare(strict_types=1);

$testsRun = 0;
$testsFailed = 0;
$failures = [];

function ok(bool $condition, string $name): void
{
    global $testsRun, $testsFailed, $failures;
    $testsRun++;
    if ($condition) {
        fwrite(STDOUT, "  ok   {$name}\n");
        return;
    }
    $testsFailed++;
    $failures[] = $name;
    fwrite(STDOUT, "  FAIL {$name}\n");
}

function eq(mixed $expected, mixed $actual, string $name): void
{
    ok($expected === $actual, $name . ' (expected ' . json_encode($expected) . ', got ' . json_encode($actual) . ')');
}

function summary(): never
{
    global $testsRun, $testsFailed;
    fwrite(STDOUT, "\n{$testsRun} assertions, {$testsFailed} failed\n");
    exit($testsFailed === 0 ? 0 : 1);
}
