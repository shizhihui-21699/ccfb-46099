<?php

declare(strict_types=1);

namespace SecurityPolicy;

/**
 * The platform baseline: a versioned schema of Rule objects. The schema is
 * the single source of truth for which policy paths exist, what types they
 * accept, and in which direction a tenant may tighten them.
 */
final class Baseline
{
    /**
     * @param array<string, Rule|array<string, mixed>> $schema
     */
    public function __construct(
        public readonly string $version,
        public readonly array $schema,
    ) {
    }

    /**
     * Build the all-baseline effective tree (used when tenant input is
     * rejected wholesale, so enforcement still has complete values).
     *
     * @return array<string, mixed>
     */
    public function defaultTree(): array
    {
        $tree = [];
        foreach ($this->schema as $key => $node) {
            if ($node instanceof Rule) {
                $tree[$key] = $node->baselineValue;
            } else {
                $tree[$key] = $this->subtreeDefaults($node);
            }
        }
        return $tree;
    }

    public function defaultEffectivePolicy(string $tenantId): EffectivePolicy
    {
        return new EffectivePolicy($tenantId, $this->version, $this->defaultTree());
    }

    /**
     * @param array<string, Rule|array<string, mixed>> $group
     * @return array<string, mixed>
     */
    private function subtreeDefaults(array $group): array
    {
        $tree = [];
        foreach ($group as $key => $node) {
            if ($node instanceof Rule) {
                $tree[$key] = $node->baselineValue;
            } else {
                $tree[$key] = $this->subtreeDefaults($node);
            }
        }
        return $tree;
    }
}
