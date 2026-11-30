<?php

declare(strict_types=1);

namespace SecurityPolicy;

/**
 * Result of an enforcement check. Enforcement never returns a bare boolean:
 * the reason is mandatory so denial paths are auditable.
 */
final class Decision
{
    private function __construct(
        public readonly bool $allowed,
        public readonly string $reason,
    ) {
    }

    public static function allow(string $reason = 'allowed by effective policy'): self
    {
        return new self(true, $reason);
    }

    public static function deny(string $reason): self
    {
        return new self(false, $reason);
    }

    /**
     * @throws PolicyDeniedException
     */
    public function mustAllow(): void
    {
        if (!$this->allowed) {
            throw new PolicyDeniedException($this->reason);
        }
    }
}
