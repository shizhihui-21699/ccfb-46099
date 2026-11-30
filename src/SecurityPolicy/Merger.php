<?php

declare(strict_types=1);

namespace SecurityPolicy;

/**
 * Merges a tenant policy onto a baseline schema.
 *
 * The baseline schema drives the entire traversal. The tenant document is
 * never iterated on its own except to reject keys the schema does not know.
 * This is what makes numeric-key reindexing, "+ keeps the left side" and
 * recursive single-value-to-array tricks structurally impossible: none of
 * PHP's array merge functions are used anywhere.
 */
final class Merger
{
    /**
     * Top-level metadata keys a tenant document may carry. They are ignored
     * by the merge rather than reported as unknown policy keys.
     */
    private const RESERVED_ROOT_KEYS = ['version', 'tenant_id', 'updated_at'];

    public function __construct(
        private readonly Baseline $baseline,
    ) {
    }

    /**
     * Strict entry point used by the application: any violation rejects the
     * whole tenant submission.
     *
     * @throws PolicyMergeException
     */
    public function merge(string $tenantId, array $tenantPolicy): EffectivePolicy
    {
        [$effective, $violations] = $this->computeSafely($tenantId, $tenantPolicy);

        if ($violations !== []) {
            throw new PolicyMergeException($tenantId, $violations);
        }

        return $effective;
    }

    /**
     * Non-throwing entry point used for audits, dry-runs and tests.
     *
     * The returned effective policy is ALWAYS safe: for every rejected tenant
     * value the corresponding baseline value stands, so no baseline restriction
     * can ever be lost or weakened through this path either.
     *
     * @return array{0: EffectivePolicy, 1: list<Violation>}
     */
    public function computeSafely(string $tenantId, array $tenantPolicy): array
    {
        // Note: array_is_list([]) is true in PHP, so an empty document is
        // explicitly treated as the empty object "no overrides".
        if ($tenantPolicy !== [] && array_is_list($tenantPolicy)) {
            // A JSON array at the root has no named policy keys at all.
            $violations = [Violation::invalidType('$', 'object', $tenantPolicy)];
            $effective = $this->baseline->defaultEffectivePolicy($tenantId);
            return [$effective, $violations];
        }

        $violations = [];
        $effectiveTree = $this->computeGroup(
            $this->baseline->schema,
            $tenantPolicy,
            '',
            true,
            $violations,
        );

        $effective = new EffectivePolicy(
            $tenantId,
            $this->baseline->version,
            $effectiveTree,
            $violations,
        );

        return [$effective, $violations];
    }

    /**
     * @param array<string, Rule|array<string, mixed>> $schemaGroup
     * @param array<string, mixed>                     $tenantGroup
     * @param list<Violation>                          $violations
     * @return array<string, mixed>
     */
    private function computeGroup(
        array $schemaGroup,
        mixed $tenantGroup,
        string $prefix,
        bool $isRoot,
        array &$violations,
    ): array {
        $result = [];

        foreach ($schemaGroup as $key => $schemaNode) {
            $path = $prefix === '' ? $key : "{$prefix}.{$key}";

            if ($schemaNode instanceof Rule) {
                // Omitted key -> null-ish path is NOT taken: absence means
                // "no override", the baseline stands with no violation.
                if (!array_key_exists($key, $tenantGroup)) {
                    $result[$key] = $schemaNode->baselineValue;
                    continue;
                }

                [$effectiveValue, $ruleViolations] = $schemaNode->apply($path, $tenantGroup[$key]);
                $result[$key] = $effectiveValue;
                foreach ($ruleViolations as $violation) {
                    $violations[] = $violation;
                }
                continue;
            }

            // Nested schema group.
            if (!array_key_exists($key, $tenantGroup)) {
                $result[$key] = $this->computeGroup($schemaNode, [], $path, false, $violations);
                continue;
            }

            $tenantNode = $tenantGroup[$key];

            if (!is_array($tenantNode) || array_is_list($tenantNode)) {
                // A list or scalar where the schema expects a named group
                // cannot merge into anything; keep the whole baseline subtree.
                $violations[] = Violation::invalidType($path, 'object', $tenantNode);
                $result[$key] = $this->computeGroup($schemaNode, [], $path, false, $violations);
                continue;
            }

            $result[$key] = $this->computeGroup($schemaNode, $tenantNode, $path, false, $violations);
        }

        // Reject every tenant key with no schema counterpart. Tenant input
        // cannot create new rules, shadow existing ones, or inject metadata
        // into the enforcement tree.
        foreach ($tenantGroup as $key => $value) {
            if (is_int($key)) {
                $violations[] = Violation::invalidType(
                    $prefix === '' ? '$' : $prefix,
                    'object with string keys',
                    $value,
                );
                continue;
            }
            if (array_key_exists($key, $schemaGroup)) {
                continue;
            }
            if ($isRoot && in_array($key, self::RESERVED_ROOT_KEYS, true)) {
                continue;
            }
            $violations[] = new Violation(
                $prefix === '' ? $key : "{$prefix}.{$key}",
                Violation::UNKNOWN_KEY,
                'unknown policy key; only keys defined by the baseline schema are accepted',
                $value,
            );
        }

        return $result;
    }
}
