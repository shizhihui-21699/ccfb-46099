<?php

declare(strict_types=1);

namespace SecurityPolicy;

/**
 * Thrown when a tenant policy contains one or more violations (weakening
 * attempts or malformed values). The effective policy computed during the
 * same run is safe to inspect via Merger::computeSafely(), which never throws.
 */
final class PolicyMergeException extends \RuntimeException
{
    /**
     * @param list<Violation> $violations
     */
    public function __construct(
        public readonly string $tenantId,
        public readonly array $violations,
    ) {
        parent::__construct(
            "tenant policy for '{$tenantId}' rejected with " . count($violations) . ' violation(s)',
        );
    }
}
