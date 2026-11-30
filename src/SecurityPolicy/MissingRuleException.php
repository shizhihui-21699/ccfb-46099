<?php

declare(strict_types=1);

namespace SecurityPolicy;

/**
 * Fail-closed signal for the enforcement layer: a rule the enforcer asked for
 * is absent from the effective policy. Callers must treat this as a denial,
 * never as "no restriction".
 */
final class MissingRuleException extends \RuntimeException
{
    public function __construct(string $path)
    {
        parent::__construct("required rule '{$path}' is missing from the effective policy; failing closed");
    }
}
