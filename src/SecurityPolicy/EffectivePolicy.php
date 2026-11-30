<?php

declare(strict_types=1);

namespace SecurityPolicy;

/**
 * Immutable result of a merge: the exact values the enforcement layer must
 * use, the baseline version it was derived from, and any violations recorded.
 *
 * The tree contains plain values only (bool/int/lists of strings/nested
 * arrays), so toArray() output is safe to persist as JSON.
 */
final class EffectivePolicy
{
    /**
     * @param array<string, mixed> $tree
     * @param list<Violation>      $violations
     */
    public function __construct(
        public readonly string $tenantId,
        public readonly string $baselineVersion,
        private readonly array $tree,
        public readonly array $violations = [],
    ) {
    }

    public function hasViolations(): bool
    {
        return $this->violations !== [];
    }

    /**
     * Dot-path lookup, e.g. get('external_link.password_required').
     * Returns $default when the path does not exist. Enforcement points that
     * require a value should use mustGet() instead.
     */
    public function get(string $path, mixed $default = null): mixed
    {
        $node = $this->tree;
        foreach (explode('.', $path) as $segment) {
            if (!is_array($node) || !array_key_exists($segment, $node)) {
                return $default;
            }
            $node = $node[$segment];
        }
        return $node;
    }

    public function mustGet(string $path): mixed
    {
        $node = $this->tree;
        foreach (explode('.', $path) as $segment) {
            if (!is_array($node) || !array_key_exists($segment, $node)) {
                throw new MissingRuleException($path);
            }
            $node = $node[$segment];
        }
        return $node;
    }

    /**
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        return $this->tree;
    }

    /**
     * Stable fingerprint of the effective values. Two tenant runs producing
     * identical effective trees yield the same fingerprint, which lets the
     * storage layer skip redundant writes and detect drift.
     */
    public function fingerprint(): string
    {
        return hash('sha256', $this->canonicalize($this->tree));
    }

    private function canonicalize(mixed $value): string
    {
        if (is_array($value)) {
            if (array_is_list($value)) {
                // Lists keep order (whitelists are order-sensitive data).
                $parts = [];
                foreach ($value as $item) {
                    $parts[] = $this->canonicalize($item);
                }
                return '[' . implode(',', $parts) . ']';
            }
            ksort($value, SORT_STRING);
            $parts = [];
            foreach ($value as $key => $item) {
                $parts[] = $key . ':' . $this->canonicalize($item);
            }
            return '{' . implode(',', $parts) . '}';
        }
        if (is_bool($value)) {
            return $value ? 'true' : 'false';
        }
        if (is_int($value)) {
            return 'i:' . $value;
        }
        if (is_string($value)) {
            return 's:' . $value;
        }
        // null/float should never appear in an effective tree.
        return 'x:' . get_debug_type($value);
    }
}
